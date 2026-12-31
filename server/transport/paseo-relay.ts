import { randomUUID } from "node:crypto";
import { promises as fs } from "node:fs";
import { platform } from "node:os";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import type { HostDirectory, HostSummary } from "@getpaseo/client";
import { createHostChannelTransport, createHostClient } from "@getpaseo/client/node";
import type {
  RpcInput,
  RpcOutput,
  SubscriptionEvent,
  SubscriptionInput,
} from "@getpaseo/plugin";
import {
  MESH_PAYLOAD_RPCS,
  MESH_SYNC_RPCS,
  MeshChannelEventSchema,
  type MeshPayloadRpcMethod,
  type MeshSyncRpcMethod,
  type meshChannelStream,
  type meshForwardRpc,
  type meshPeerStateRpc,
  type meshReplyRpc,
} from "../../shared/contracts";
import {
  type LinkStateEntry,
  PLUGIN_ID,
  PLUGIN_VERSION,
  type PeerLinkDirection,
} from "../../shared/types";
import { resolvePaseoHome } from "../journal";
import { redactError } from "../redact";
import { compareAscii } from "../election";
import {
  MAX_FORWARD_TTL,
  type RouteEntry,
  computeRoutingTable,
  exportReachableTopology,
  linkStateContentEquals,
  mergeTopologyIntoLinkState,
  normalizeLinkStateEntry,
  pruneUnreachableLinkState,
} from "../routing";
import {
  type MeshTransport,
  type PeerDescriptor,
  type ProviderSnapshotEntry,
  type ReverseRpcHandler,
  isProviderActiveInSnapshot,
} from "./interface";

export interface LocalBootstrapInfo {
  listen: string;
  localCredential?: string;
}

export interface PluginRpcSubscription {
  readonly ready: Promise<{ subscriptionId: string }>;
  subscribe(observer: {
    snapshot(snapshot: { subscriptionId: string }): void;
    update(message: { type: string; payload?: unknown }): void;
    error?(error: unknown): void;
  }): () => void;
  release(): Promise<void>;
}

export interface RoutedDaemonClient {
  connect(): Promise<void>;
  close(): Promise<void>;
  getProvidersSnapshot(): Promise<{
    entries: Array<{ provider: string; enabled?: boolean; status: string }>;
  }>;
  invokePluginRpc(pluginId: string, method: string, input: unknown): Promise<unknown>;
  observePluginRpc(
    pluginId: string,
    method: string,
    input: unknown,
  ): PluginRpcSubscription;
  subscribeConnectionStatus?(
    listener: (state: { status: string; reason?: string }) => void,
  ): () => void;
}

export interface LocalDaemonClient extends RoutedDaemonClient {
  observeHosts(): {
    readonly ready: Promise<HostDirectory & { subscriptionId: string }>;
    subscribe(observer: {
      snapshot(snapshot: HostDirectory): void;
      update(message: { type: string; payload?: unknown }): void;
      error?(error: unknown): void;
    }): () => void;
    release(): Promise<void>;
  };
  openHostRoute(serverId: string, scopeId: string): Promise<string>;
  closeHostRoute(routeId: string): void;
  observeEvents(events: string[]): {
    subscribe(observer: {
      snapshot(snapshot: unknown): void;
      update(message: { type: string; payload?: unknown }): void;
      error?(error: unknown): void;
    }): () => void;
    release(): Promise<void>;
  };
}

export interface PaseoRelayClientFactory {
  createLocalClient(bootstrap: LocalBootstrapInfo): LocalDaemonClient;
  createRemoteClient(
    localClient: LocalDaemonClient,
    serverId: string,
    scopeId: string,
    routeId: string,
  ): RoutedDaemonClient;
}

const BOOTSTRAP_RETRY_CAP_MS = 5_000;

export interface PaseoRelayTransportOptions {
  paseoHome?: string;
  env?: NodeJS.ProcessEnv;
  getExcludedProviders?: () => string[];
  bootstrapReader?: (paseoHome: string) => Promise<LocalBootstrapInfo>;
  clientFactory?: PaseoRelayClientFactory;
  bootstrapRetryBaseMs?: number;
  noPluginRetryBaseMs?: number;
  transientRetryBaseMs?: number;
  reverseRpcTimeoutMs?: number;
  welcomeTimeoutMs?: number;
}

export async function readLocalPaseoBootstrap(
  paseoHome: string,
): Promise<LocalBootstrapInfo> {
  const pidPath = join(paseoHome, "paseo.pid");
  const pidParsed = JSON.parse(await fs.readFile(pidPath, "utf8")) as {
    ownerEndpoint?: unknown;
    listen?: unknown;
  };
  if (typeof pidParsed.ownerEndpoint === "string" && pidParsed.ownerEndpoint.trim()) {
    return { listen: pidParsed.ownerEndpoint.trim() };
  }

  if (typeof pidParsed.listen !== "string" || !pidParsed.listen.trim()) {
    throw new Error("paseo.pid is missing a valid listen address");
  }

  const localCredential = (await fs.readFile(join(paseoHome, "local-credential"), "utf8")).trim();
  if (!localCredential) {
    throw new Error("local-credential file is empty");
  }

  return {
    listen: pidParsed.listen.trim(),
    localCredential,
  };
}

export function createDefaultClientFactory(
  hostClientCreator: typeof createHostClient = createHostClient,
): PaseoRelayClientFactory {
  return {
    createLocalClient(bootstrap: LocalBootstrapInfo): LocalDaemonClient {
      const client = hostClientCreator(bootstrap.listen, {
        clientId: `paseo-auth-sync-local-${randomUUID()}`,
        clientType: "cli",
        ...(bootstrap.localCredential ? { localCredential: () => bootstrap.localCredential } : {}),
        reconnect: { enabled: true },
      });
      // SAFETY: The SDK client implements the local relay subset; tests inject a narrower client.
      return client as unknown as LocalDaemonClient;
    },
    createRemoteClient(
      localClient: LocalDaemonClient,
      serverId: string,
      scopeId: string,
      routeId: string,
    ): RoutedDaemonClient {
      const client = hostClientCreator("ws://127.0.0.1:0/ws", {
        clientId: scopeId,
        clientType: "cli",
        reconnect: { enabled: false },
        transportFactory: createHostChannelTransport(
          // SAFETY: The default factory receives the SDK client created by createLocalClient.
          localClient as unknown as ReturnType<typeof createHostClient>,
          serverId,
          scopeId,
          routeId,
        ),
      });
      // SAFETY: The SDK client provides the routed RPC subset used by this transport.
      return client as unknown as RoutedDaemonClient;
    },
  };
}

function isPluginUnavailableError(error: unknown): boolean {
  const message = (error instanceof Error ? error.message : String(error)).toLowerCase();
  return (
    message.includes("plugin is not available") ||
    message.includes("plugin_not_available") ||
    message.includes("plugin not found") ||
    message.includes("plugin is disabled")
  );
}

interface OutboundLinkState {
  inHostDirectory: boolean;
  hostOnline: boolean;
  client: RoutedDaemonClient | null;
  routeId: string | null;
  channelId: string | null;
  channelSub: PluginRpcSubscription | null;
  channelUnsub: (() => void) | null;
  statusUnsub: (() => void) | null;
  welcomeReceived: boolean;
  connecting: Promise<void> | null;
  probing: Promise<void> | null;
  rejectPendingWelcome: ((error: Error) => void) | null;
  retryKind: "none" | "no_plugin" | "transient";
  retryAttempts: number;
  retryTimer: ReturnType<typeof setTimeout> | null;
}

interface InboundLinkState {
  channelId: string;
  push: (event: SubscriptionEvent<typeof meshChannelStream>) => Promise<void>;
  signal: AbortSignal;
}

interface UnifiedPeerState {
  serverId: string;
  label: string;
  hasPlugin: boolean;
  enabledProviders: string[];
  excludedProviders: string[];
  knownPeerIds: string[];
  outbound: OutboundLinkState;
  inbound: InboundLinkState | null;
  lastSentStateSig: string | null;
}

interface PendingReverseCall {
  channelId: string;
  serverId: string;
  method: MeshSyncRpcMethod;
  resolve: (value: unknown) => void;
  reject: (error: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

export class PaseoRelayTransport implements MeshTransport {
  private readonly paseoHome: string;
  private readonly getExcludedProviders: () => string[];
  private readonly bootstrapReader: (paseoHome: string) => Promise<LocalBootstrapInfo>;
  private readonly clientFactory: PaseoRelayClientFactory;
  private readonly bootstrapRetryBaseMs: number;
  private readonly noPluginRetryBaseMs: number;
  private readonly transientRetryBaseMs: number;
  private readonly reverseRpcTimeoutMs: number;
  private readonly welcomeTimeoutMs: number;
  private bootstrapAbort: AbortController | null = null;
  private localClient: LocalDaemonClient | null = null;
  private hostsSub: { release(): Promise<void> } | null = null;
  private hostsUnsub: (() => void) | null = null;
  private eventsSub: { release(): Promise<void> } | null = null;
  private eventsUnsub: (() => void) | null = null;
  private readonly peers = new Map<string, UnifiedPeerState>();
  private readonly linkState = new Map<string, LinkStateEntry>();
  private routes = new Map<string, RouteEntry>();
  private readonly pendingReverseCalls = new Map<string, PendingReverseCall>();
  private readonly peerListeners = new Set<() => void>();
  private readonly providerListeners = new Set<() => void>();
  private reverseRpcHandler: ReverseRpcHandler | null = null;
  private localEnabledProviders: string[] = [];
  private localExcludedProviders: string[] = [];
  private localStateSeeded = false;
  private selfEpoch = Date.now();
  private selfSeq = 0;
  private _selfServerId = "";
  private _selfLabel = "";
  private stopped = false;

  constructor(options: PaseoRelayTransportOptions = {}) {
    this.paseoHome = options.paseoHome ?? resolvePaseoHome(options.env);
    this.getExcludedProviders = options.getExcludedProviders ?? (() => []);
    this.bootstrapReader = options.bootstrapReader ?? readLocalPaseoBootstrap;
    this.clientFactory = options.clientFactory ?? createDefaultClientFactory();
    this.bootstrapRetryBaseMs = options.bootstrapRetryBaseMs ?? 250;
    this.noPluginRetryBaseMs = options.noPluginRetryBaseMs ?? 30_000;
    this.transientRetryBaseMs = options.transientRetryBaseMs ?? 2_000;
    this.reverseRpcTimeoutMs = options.reverseRpcTimeoutMs ?? 35_000;
    this.welcomeTimeoutMs = options.welcomeTimeoutMs ?? 10_000;
    this.localExcludedProviders = [...this.getExcludedProviders()].sort(compareAscii);
  }

  get selfServerId(): string {
    return this._selfServerId;
  }

  get selfLabel(): string {
    return this._selfLabel;
  }

  setReverseRpcHandler(handler: ReverseRpcHandler): void {
    this.reverseRpcHandler = handler;
  }

  async updateLocalPeerState(state: {
    enabledProviders: string[];
    excludedProviders: string[];
  }): Promise<void> {
    this.localStateSeeded = true;
    this.localEnabledProviders = [...state.enabledProviders].sort(compareAscii);
    this.localExcludedProviders = [...state.excludedProviders].sort(compareAscii);
    await this.syncLocalPeerStateToPeers();
  }

  async start(): Promise<void> {
    this.stopped = false;
    this.localExcludedProviders = [...this.getExcludedProviders()].sort(compareAscii);
    const bootstrap = await this.waitForBootstrap();
    if (!bootstrap) return;
    const localClient = this.clientFactory.createLocalClient(bootstrap);
    this.localClient = localClient;
    await localClient.connect();

    const eventsSub = localClient.observeEvents(["providers_snapshot_update"]);
    this.eventsSub = eventsSub;
    this.eventsUnsub = eventsSub.subscribe({
      snapshot: () => {},
      update: (message) => {
        if (message.type === "providers_snapshot_update") {
          this.emitProvidersChanged();
        }
      },
    });

    if (!this.localStateSeeded) {
      const localProviders = await this.listLocalProviders();
      this.localEnabledProviders = localProviders
        .filter(isProviderActiveInSnapshot)
        .map((entry) => entry.id)
        .sort(compareAscii);
    }

    const subscription = localClient.observeHosts();
    this.hostsSub = subscription;

    this.hostsUnsub = subscription.subscribe({
      snapshot: (directory) => {
        void this.applyHostDirectory(directory);
      },
      update: (message) => {
        if (
          message.type === "hosts.changed" &&
          message.payload &&
          typeof message.payload === "object" &&
          "directory" in message.payload
        ) {
          const directory = (message.payload as { directory: HostDirectory }).directory;
          void this.applyHostDirectory(directory);
        }
      },
    });

    const initial = await subscription.ready;
    await this.applyHostDirectory(initial);
  }

  private async waitForBootstrap(): Promise<LocalBootstrapInfo | null> {
    const abort = new AbortController();
    this.bootstrapAbort = abort;
    let lastReason: string | null = null;

    for (let attempt = 0; !abort.signal.aborted; attempt += 1) {
      try {
        const bootstrap = await this.bootstrapReader(this.paseoHome);
        return abort.signal.aborted ? null : bootstrap;
      } catch (error) {
        const reason = redactError(error);
        if (reason !== lastReason) {
          console.error(
            `[paseo-auth-sync] Waiting for the local daemon: ${reason}`,
          );
          lastReason = reason;
        }
      }
      const delayMs = Math.min(
        this.bootstrapRetryBaseMs * 2 ** attempt,
        BOOTSTRAP_RETRY_CAP_MS,
      );
      await sleep(delayMs, undefined, { signal: abort.signal }).catch(
        () => undefined,
      );
    }
    return null;
  }

  async stop(): Promise<void> {
    this.stopped = true;
    this.bootstrapAbort?.abort();
    this.hostsUnsub?.();
    this.hostsUnsub = null;
    this.eventsUnsub?.();
    this.eventsUnsub = null;

    this.rejectAllPendingReverseCalls(new Error("Auth Sync transport stopped"));

    const closePromises: Promise<void>[] = [];
    for (const peer of this.peers.values()) {
      this.clearRetryTimer(peer);
      peer.inbound = null;
      closePromises.push(this.disconnectOutbound(peer));
    }
    await Promise.allSettled(closePromises);
    this.peers.clear();
    this.linkState.clear();
    this.routes.clear();

    if (this.eventsSub) {
      await this.eventsSub.release().catch(() => undefined);
      this.eventsSub = null;
    }

    if (this.hostsSub) {
      await this.hostsSub.release().catch(() => undefined);
      this.hostsSub = null;
    }

    if (this.localClient) {
      await this.localClient.close().catch(() => undefined);
      this.localClient = null;
    }
  }

  listPeers(): PeerDescriptor[] {
    const descriptors: PeerDescriptor[] = [];
    const emittedIds = new Set<string>();

    for (const peer of this.peers.values()) {
      emittedIds.add(peer.serverId);
      const channelReady = this.isChannelReady(peer);
      if (channelReady) {
        descriptors.push({
          serverId: peer.serverId,
          label: peer.label,
          online: true,
          hasPlugin: peer.hasPlugin,
          channelReady: true,
          linkDirection: this.getLinkDirection(peer),
          hops: 1,
          viaServerIds: [],
          inHostDirectory: peer.outbound.inHostDirectory,
          enabledProviders: [...peer.enabledProviders],
          excludedProviders: [...peer.excludedProviders],
          knownPeerIds: [...peer.knownPeerIds],
        });
        continue;
      }

      const route = this.routes.get(peer.serverId);
      const lsa = this.linkState.get(peer.serverId);
      if (route && route.hops >= 2 && lsa) {
        descriptors.push({
          serverId: peer.serverId,
          label: lsa.label || peer.label,
          online: true,
          hasPlugin: true,
          channelReady: true,
          linkDirection: "relayed",
          hops: route.hops,
          viaServerIds: [...route.viaServerIds],
          inHostDirectory: peer.outbound.inHostDirectory,
          enabledProviders: [...lsa.enabledProviders],
          excludedProviders: [...lsa.excludedProviders],
          knownPeerIds: [...lsa.directPeerIds],
        });
        continue;
      }

      descriptors.push({
        serverId: peer.serverId,
        label: peer.label,
        online: this.isPeerOnline(peer),
        hasPlugin: peer.hasPlugin,
        channelReady: false,
        linkDirection: this.getLinkDirection(peer),
        inHostDirectory: peer.outbound.inHostDirectory,
        enabledProviders: [...peer.enabledProviders],
        excludedProviders: [...peer.excludedProviders],
        knownPeerIds: [...peer.knownPeerIds],
      });
    }

    const relayedIds = [...this.routes.keys()]
      .filter((id) => !emittedIds.has(id))
      .sort(compareAscii);

    for (const serverId of relayedIds) {
      const route = this.routes.get(serverId);
      const lsa = this.linkState.get(serverId);
      if (!route || !lsa) continue;
      descriptors.push({
        serverId,
        label: lsa.label || serverId,
        online: true,
        hasPlugin: true,
        channelReady: true,
        linkDirection: "relayed",
        hops: route.hops,
        viaServerIds: [...route.viaServerIds],
        inHostDirectory: false,
        enabledProviders: [...lsa.enabledProviders],
        excludedProviders: [...lsa.excludedProviders],
        knownPeerIds: [...lsa.directPeerIds],
      });
    }

    return descriptors;
  }

  async listLocalProviders(): Promise<ProviderSnapshotEntry[]> {
    if (!this.localClient) {
      return [];
    }
    const snapshot = await this.localClient.getProvidersSnapshot();
    return snapshot.entries.map((entry) => ({
      id: entry.provider,
      enabled: entry.enabled === true,
      status: String(entry.status),
    }));
  }

  async invoke<TInput, TOutput>(
    targetServerId: string,
    method: string,
    input: TInput,
  ): Promise<TOutput> {
    const directPeer = this.peers.get(targetServerId);
    if (
      directPeer &&
      (this.isOutboundReady(directPeer) || this.isInboundReady(directPeer))
    ) {
      return this.invokeDirect<TInput, TOutput>(targetServerId, method, input);
    }

    const route = this.routes.get(targetServerId);
    if (route && route.hops >= 2) {
      if (!(method in MESH_PAYLOAD_RPCS)) {
        throw new Error(`Unsupported forwarded RPC method: ${method}`);
      }
      const payloadMethod = method as MeshPayloadRpcMethod;
      const response = await this.invokeDirect<
        RpcInput<typeof meshForwardRpc>,
        RpcOutput<typeof meshForwardRpc>
      >(route.nextHopServerId, "mesh.forward", {
        originServerId: this._selfServerId,
        targetServerId,
        method: payloadMethod,
        input,
        ttl: MAX_FORWARD_TTL,
        visited: [this._selfServerId],
      });
      const contract = MESH_PAYLOAD_RPCS[payloadMethod];
      const parsed = contract.output.safeParse(response.output);
      if (!parsed.success) {
        throw new Error(`Invalid forwarded RPC output for ${payloadMethod}`);
      }
      return parsed.data as TOutput;
    }

    if (directPeer) {
      return this.invokeDirect<TInput, TOutput>(targetServerId, method, input);
    }

    throw new Error(`Peer ${targetServerId} is not online`);
  }

  private async invokeDirect<TInput, TOutput>(
    targetServerId: string,
    method: string,
    input: TInput,
  ): Promise<TOutput> {
    const peer = this.peers.get(targetServerId);
    if (!peer) {
      throw new Error(`Peer ${targetServerId} is not online`);
    }

    if (
      !this.isOutboundReady(peer) &&
      !this.isInboundReady(peer) &&
      peer.outbound.inHostDirectory &&
      peer.outbound.hostOnline &&
      peer.hasPlugin
    ) {
      if (peer.outbound.probing) {
        await peer.outbound.probing.catch(() => undefined);
      } else if (peer.outbound.retryTimer === null) {
        await this.probePeer(peer);
      }
    }

    if (this.isOutboundReady(peer) && peer.outbound.client) {
      const client = peer.outbound.client;
      try {
        return (await client.invokePluginRpc(PLUGIN_ID, method, input)) as TOutput;
      } catch (error) {
        if (isPluginUnavailableError(error)) {
          if (!this.isInboundReady(peer)) {
            peer.hasPlugin = false;
          }
          await this.disconnectOutbound(peer);
          this.scheduleOutboundRetry(peer, "no_plugin");
          this.refreshSelfLinkStateAndRoutes();
          this.emitPeersChanged();
        }
        throw error;
      }
    }

    if (this.isInboundReady(peer) && peer.inbound) {
      if (!(method in MESH_SYNC_RPCS)) {
        throw new Error(`Unsupported reverse RPC method: ${method}`);
      }
      return this.invokeViaInboundChannel<TOutput>(
        peer,
        method as MeshSyncRpcMethod,
        input,
      );
    }

    throw new Error(`Peer ${targetServerId} is not online`);
  }

  async handleMeshForward(
    input: RpcInput<typeof meshForwardRpc>,
  ): Promise<RpcOutput<typeof meshForwardRpc>> {
    if (this.stopped || !this._selfServerId) {
      throw new Error("Auth Sync transport is not ready");
    }
    if (input.ttl <= 0) {
      throw new Error(`Forward TTL exceeded for ${input.targetServerId}`);
    }
    if (input.originServerId === this._selfServerId) {
      throw new Error("Cannot forward RPC originated from self");
    }
    if (input.visited.includes(this._selfServerId)) {
      throw new Error(`Routing loop detected at ${this._selfServerId}`);
    }

    if (input.targetServerId === this._selfServerId) {
      if (!this.reverseRpcHandler) {
        throw new Error("Reverse RPC handler is not registered");
      }
      const contract = MESH_PAYLOAD_RPCS[input.method];
      const parsedInput = contract.input.safeParse(input.input);
      if (!parsedInput.success) {
        throw new Error(`Invalid forwarded input for ${input.method}`);
      }
      if (parsedInput.data.fromServerId !== input.originServerId) {
        throw new Error(
          `Sender mismatch on forwarded ${input.method}: expected ${input.originServerId}`,
        );
      }
      const output = await this.reverseRpcHandler(
        input.originServerId,
        input.method,
        parsedInput.data,
      );
      return { output };
    }

    const route = this.routes.get(input.targetServerId);
    if (!route || !route.nextHopServerId) {
      throw new Error(`No route to peer ${input.targetServerId}`);
    }
    if (input.visited.includes(route.nextHopServerId)) {
      throw new Error(
        `Routing loop avoided toward ${input.targetServerId} via ${route.nextHopServerId}`,
      );
    }

    return this.invokeDirect<
      RpcInput<typeof meshForwardRpc>,
      RpcOutput<typeof meshForwardRpc>
    >(route.nextHopServerId, "mesh.forward", {
      originServerId: input.originServerId,
      targetServerId: input.targetServerId,
      method: input.method,
      input: input.input,
      ttl: input.ttl - 1,
      visited: [...input.visited, this._selfServerId],
    });
  }

  onPeersChanged(listener: () => void): () => void {
    this.peerListeners.add(listener);
    return () => {
      this.peerListeners.delete(listener);
    };
  }

  onProvidersChanged(listener: () => void): () => void {
    this.providerListeners.add(listener);
    return () => {
      this.providerListeners.delete(listener);
    };
  }

  handleMeshChannel(
    input: SubscriptionInput<typeof meshChannelStream>,
    context: {
      push: (event: SubscriptionEvent<typeof meshChannelStream>) => Promise<void>;
      signal: AbortSignal;
    },
  ): void {
    if (this.stopped || !this._selfServerId) {
      throw new Error("Auth Sync transport is not ready");
    }
    if (input.serverId === this._selfServerId) {
      throw new Error("Cannot open mesh channel to self");
    }
    if (context.signal.aborted) {
      throw new Error("Mesh channel aborted before startup");
    }

    const peer = this.getOrCreatePeer(input.serverId, input.label || input.serverId);
    if (peer.inbound && peer.inbound.channelId !== input.channelId) {
      this.rejectPendingReverseCallsForChannel(
        peer.inbound.channelId,
        new Error(`Peer ${input.serverId} reconnected on a new channel`),
      );
    }

    const inboundEntry: InboundLinkState = {
      channelId: input.channelId,
      push: context.push,
      signal: context.signal,
    };
    peer.inbound = inboundEntry;
    peer.hasPlugin = true;
    if (input.label) {
      peer.label = input.label;
    }
    peer.enabledProviders = [...input.enabledProviders];
    peer.excludedProviders = [...input.excludedProviders];
    peer.knownPeerIds = [...input.knownPeerIds];
    this.ingestRemoteTopology(input.serverId, input.topology, true);

    const localState = this.buildLocalStateFields();
    peer.lastSentStateSig = JSON.stringify(localState);

    void context
      .push({
        type: "welcome",
        serverId: this._selfServerId,
        pluginVersion: PLUGIN_VERSION,
        os: platform(),
        ...localState,
      })
      .catch(() => undefined);

    context.signal.addEventListener(
      "abort",
      () => {
        this.rejectPendingReverseCallsForChannel(
          input.channelId,
          new Error(`Inbound channel closed for ${input.serverId}`),
        );
        const current = this.peers.get(input.serverId);
        if (!current || current.inbound !== inboundEntry) {
          return;
        }
        current.inbound = null;
        if (!current.outbound.inHostDirectory) {
          this.peers.delete(input.serverId);
        } else if (!this.isChannelReady(current)) {
          current.lastSentStateSig = null;
        }
        this.refreshSelfLinkStateAndRoutes();
        void this.syncLocalPeerStateToPeers();
        this.emitPeersChanged();
      },
      { once: true },
    );

    void this.syncLocalPeerStateToPeers();
    this.emitPeersChanged();
  }

  handleMeshPeerState(
    input: RpcInput<typeof meshPeerStateRpc>,
  ): RpcOutput<typeof meshPeerStateRpc> {
    const peer = this.peers.get(input.serverId);
    if (!peer || peer.inbound?.channelId !== input.channelId) {
      return { accepted: false };
    }

    if (input.label) {
      peer.label = input.label;
    }
    peer.enabledProviders = [...input.enabledProviders];
    peer.excludedProviders = [...input.excludedProviders];
    peer.knownPeerIds = [...input.knownPeerIds];
    const topologyChanged = this.ingestRemoteTopology(
      input.serverId,
      input.topology,
      false,
    );
    if (topologyChanged) {
      void this.syncLocalPeerStateToPeers();
    }
    this.emitPeersChanged();
    return { accepted: true };
  }

  handleMeshReply(
    input: RpcInput<typeof meshReplyRpc>,
  ): RpcOutput<typeof meshReplyRpc> {
    const pending = this.pendingReverseCalls.get(input.callId);
    if (!pending || pending.channelId !== input.channelId) {
      return { accepted: false };
    }

    this.pendingReverseCalls.delete(input.callId);
    clearTimeout(pending.timer);

    if (!input.ok) {
      pending.reject(new Error(input.error));
      return { accepted: true };
    }

    const contract = MESH_SYNC_RPCS[pending.method];
    const parsed = contract.output.safeParse(input.output);
    if (!parsed.success) {
      pending.reject(
        new Error(`Invalid reverse RPC output for ${pending.method}`),
      );
      return { accepted: false };
    }

    pending.resolve(parsed.data);
    return { accepted: true };
  }

  private isOutboundReady(peer: UnifiedPeerState): boolean {
    return (
      peer.outbound.hostOnline &&
      peer.outbound.client !== null &&
      peer.outbound.welcomeReceived
    );
  }

  private isInboundReady(peer: UnifiedPeerState): boolean {
    return peer.inbound !== null && !peer.inbound.signal.aborted;
  }

  private isChannelReady(peer: UnifiedPeerState): boolean {
    return this.isOutboundReady(peer) || this.isInboundReady(peer);
  }

  private isPeerOnline(peer: UnifiedPeerState): boolean {
    return (
      this.isChannelReady(peer) ||
      (peer.outbound.inHostDirectory && peer.outbound.hostOnline)
    );
  }

  private getLinkDirection(peer: UnifiedPeerState): PeerLinkDirection {
    const out = this.isOutboundReady(peer);
    const inb = this.isInboundReady(peer);
    if (out && inb) return "both";
    if (out) return "outbound";
    if (inb) return "inbound";
    return "none";
  }

  private getOrCreatePeer(serverId: string, label: string): UnifiedPeerState {
    let peer = this.peers.get(serverId);
    if (!peer) {
      peer = {
        serverId,
        label: label || serverId,
        hasPlugin: true,
        enabledProviders: [],
        excludedProviders: [],
        knownPeerIds: [],
        outbound: {
          inHostDirectory: false,
          hostOnline: false,
          client: null,
          routeId: null,
          channelId: null,
          channelSub: null,
          channelUnsub: null,
          statusUnsub: null,
          welcomeReceived: false,
          connecting: null,
          probing: null,
          rejectPendingWelcome: null,
          retryKind: "none",
          retryAttempts: 0,
          retryTimer: null,
        },
        inbound: null,
        lastSentStateSig: null,
      };
      this.peers.set(serverId, peer);
    }
    return peer;
  }

  private getActiveDirectPeerIds(): string[] {
    const ids: string[] = [];
    for (const peer of this.peers.values()) {
      if (!peer.serverId || peer.serverId === this._selfServerId) continue;
      if (this.isChannelReady(peer)) {
        ids.push(peer.serverId);
      }
    }
    return ids.sort(compareAscii);
  }

  private refreshSelfLinkStateAndRoutes(): boolean {
    if (!this._selfServerId) {
      const hadRoutes = this.routes.size > 0;
      this.routes.clear();
      return hadRoutes;
    }

    const directPeerIds = this.getActiveDirectPeerIds();
    const candidate = normalizeLinkStateEntry({
      serverId: this._selfServerId,
      label: this._selfLabel,
      epoch: this.selfEpoch,
      seq: this.selfSeq,
      enabledProviders: [...this.localEnabledProviders],
      excludedProviders: [...this.localExcludedProviders],
      directPeerIds,
    });

    const existingSelf = this.linkState.get(this._selfServerId);
    let changed = false;
    if (!existingSelf || !linkStateContentEquals(existingSelf, candidate)) {
      this.selfSeq += 1;
      this.linkState.set(
        this._selfServerId,
        normalizeLinkStateEntry({
          ...candidate,
          epoch: this.selfEpoch,
          seq: this.selfSeq,
        }),
      );
      changed = true;
    }

    const directSet = new Set(directPeerIds);
    const nextRoutes = computeRoutingTable(
      this._selfServerId,
      directSet,
      this.linkState,
    );
    const pruned = pruneUnreachableLinkState(
      this._selfServerId,
      nextRoutes,
      this.linkState,
    );
    if (
      pruned ||
      nextRoutes.size !== this.routes.size ||
      [...nextRoutes.entries()].some(([id, route]) => {
        const prev = this.routes.get(id);
        return (
          !prev ||
          prev.nextHopServerId !== route.nextHopServerId ||
          prev.hops !== route.hops
        );
      })
    ) {
      changed = true;
    }
    this.routes = nextRoutes;
    return changed;
  }

  private ingestRemoteTopology(
    senderServerId: string,
    topology: readonly LinkStateEntry[] | undefined,
    forceReplaceDirectSender: boolean,
  ): boolean {
    let changed = this.refreshSelfLinkStateAndRoutes();
    if (topology && topology.length > 0 && this._selfServerId) {
      const merged = mergeTopologyIntoLinkState(
        this._selfServerId,
        senderServerId,
        topology,
        this.linkState,
        { forceReplaceDirectSender },
      );
      if (merged) {
        changed = true;
      }
    }
    if (this.refreshSelfLinkStateAndRoutes()) {
      changed = true;
    }
    return changed;
  }

  private buildLocalStateFields(): {
    label: string;
    enabledProviders: string[];
    excludedProviders: string[];
    knownPeerIds: string[];
    topology: LinkStateEntry[];
  } {
    this.refreshSelfLinkStateAndRoutes();
    return {
      label: this._selfLabel,
      enabledProviders: [...this.localEnabledProviders],
      excludedProviders: [...this.localExcludedProviders],
      knownPeerIds: this.getActiveDirectPeerIds(),
      topology: exportReachableTopology(
        this._selfServerId,
        this.routes,
        this.linkState,
      ),
    };
  }

  private async syncLocalPeerStateToPeers(): Promise<void> {
    if (this.stopped || !this._selfServerId) return;
    const stateFields = this.buildLocalStateFields();
    const sig = JSON.stringify(stateFields);
    const updates: Promise<void>[] = [];

    for (const peer of this.peers.values()) {
      if (!this.isChannelReady(peer)) continue;
      if (peer.lastSentStateSig === sig) continue;
      peer.lastSentStateSig = sig;

      if (
        this.isOutboundReady(peer) &&
        peer.outbound.client &&
        peer.outbound.channelId
      ) {
        const client = peer.outbound.client;
        const channelId = peer.outbound.channelId;
        updates.push(
          client
            .invokePluginRpc(PLUGIN_ID, "mesh.peer_state", {
              channelId,
              serverId: this._selfServerId,
              ...stateFields,
            })
            .then(() => undefined)
            .catch(() => {
              if (peer.lastSentStateSig === sig) {
                peer.lastSentStateSig = null;
              }
            }),
        );
      } else if (this.isInboundReady(peer) && peer.inbound) {
        updates.push(
          peer.inbound
            .push({
              type: "peer_state",
              ...stateFields,
            })
            .catch(() => {
              if (peer.lastSentStateSig === sig) {
                peer.lastSentStateSig = null;
              }
            }),
        );
      }
    }

    if (updates.length > 0) {
      await Promise.allSettled(updates);
    }
  }

  private async applyHostDirectory(directory: HostDirectory): Promise<void> {
    if (this.stopped) return;
    this._selfServerId = directory.self.serverId;
    this._selfLabel = directory.self.label;

    const seenServerIds = new Set<string>();
    const probes: Promise<void>[] = [];

    for (const host of directory.hosts) {
      if (!host.serverId || host.serverId === this._selfServerId) continue;
      seenServerIds.add(host.serverId);
      const isOnline = host.enabled && host.status === "online";
      const label = host.label ?? host.serverId;

      const peer = this.getOrCreatePeer(host.serverId, label);
      peer.label = label;
      peer.outbound.inHostDirectory = true;

      const wasOnline = peer.outbound.hostOnline;
      peer.outbound.hostOnline = isOnline;

      if (
        isOnline &&
        (!wasOnline ||
          (!this.isOutboundReady(peer) &&
            !peer.outbound.probing &&
            peer.outbound.retryTimer === null))
      ) {
        this.clearRetryTimer(peer);
        peer.outbound.retryKind = "none";
        peer.outbound.retryAttempts = 0;
        probes.push(this.probePeer(peer));
      } else if (
        !isOnline &&
        (wasOnline ||
          peer.outbound.client ||
          peer.outbound.channelSub ||
          peer.outbound.retryTimer !== null)
      ) {
        this.clearRetryTimer(peer);
        peer.outbound.retryKind = "none";
        peer.outbound.retryAttempts = 0;
        if (!this.isInboundReady(peer)) {
          peer.enabledProviders = [];
          peer.excludedProviders = [];
          peer.knownPeerIds = [];
          peer.lastSentStateSig = null;
        }
        probes.push(this.disconnectOutbound(peer));
      }
    }

    for (const [serverId, peer] of this.peers.entries()) {
      if (!seenServerIds.has(serverId)) {
        peer.outbound.inHostDirectory = false;
        peer.outbound.hostOnline = false;
        this.clearRetryTimer(peer);
        peer.outbound.retryKind = "none";
        peer.outbound.retryAttempts = 0;
        probes.push(this.disconnectOutbound(peer));
        if (!this.isInboundReady(peer)) {
          this.peers.delete(serverId);
        }
      }
    }

    await Promise.allSettled(probes);
    void this.syncLocalPeerStateToPeers();
    this.emitPeersChanged();
  }

  private async ensurePeerConnected(
    peer: UnifiedPeerState,
  ): Promise<RoutedDaemonClient> {
    if (peer.outbound.client) {
      return peer.outbound.client;
    }
    if (peer.outbound.connecting) {
      await peer.outbound.connecting;
      if (peer.outbound.client) return peer.outbound.client;
      throw new Error(`Failed to connect routed client to ${peer.serverId}`);
    }
    if (!this.localClient) {
      throw new Error("Local Paseo client is not connected");
    }

    const connectWork = (async () => {
      const localClient = this.localClient;
      if (!localClient) return;
      const scopeId = randomUUID();
      const routeId = await localClient.openHostRoute(peer.serverId, scopeId);
      const remoteClient = this.clientFactory.createRemoteClient(
        localClient,
        peer.serverId,
        scopeId,
        routeId,
      );
      try {
        await remoteClient.connect();
        if (this.stopped || !peer.outbound.hostOnline) {
          await remoteClient.close().catch(() => undefined);
          localClient.closeHostRoute(routeId);
          return;
        }
        peer.outbound.client = remoteClient;
        peer.outbound.routeId = routeId;
        if (remoteClient.subscribeConnectionStatus) {
          peer.outbound.statusUnsub = remoteClient.subscribeConnectionStatus(
            (state) => {
              if (
                (state.status === "disconnected" || state.status === "disposed") &&
                peer.outbound.client === remoteClient
              ) {
                void this.handleOutboundClosed(
                  peer,
                  remoteClient,
                  state.reason ?? `Route ${state.status}`,
                );
              }
            },
          );
        }
      } catch (error) {
        await remoteClient.close().catch(() => undefined);
        try {
          localClient.closeHostRoute(routeId);
        } catch {
          console.warn("[paseo-auth-sync] Failed to close route after connection error");
        }
        throw error;
      }
    })();

    peer.outbound.connecting = connectWork;
    try {
      await connectWork;
    } finally {
      if (peer.outbound.connecting === connectWork) {
        peer.outbound.connecting = null;
      }
    }

    if (!peer.outbound.client) {
      throw new Error(`Routed client for ${peer.serverId} closed during connect`);
    }
    return peer.outbound.client;
  }

  private async probePeer(peer: UnifiedPeerState): Promise<void> {
    if (this.stopped || !peer.outbound.hostOnline || !this._selfServerId) {
      return;
    }
    if (peer.outbound.probing) {
      return peer.outbound.probing;
    }

    const work = this.runPeerProbe(peer).finally(() => {
      if (peer.outbound.probing === work) {
        peer.outbound.probing = null;
      }
    });
    peer.outbound.probing = work;
    return work;
  }

  private async runPeerProbe(peer: UnifiedPeerState): Promise<void> {
    if (this.stopped || !peer.outbound.hostOnline || !this._selfServerId) {
      return;
    }

    let welcomeTimer: ReturnType<typeof setTimeout> | null = null;
    try {
      const remoteClient = await this.ensurePeerConnected(peer);
      if (this.stopped || !peer.outbound.hostOnline) return;

      peer.outbound.channelUnsub?.();
      peer.outbound.channelUnsub = null;
      if (peer.outbound.channelSub) {
        await peer.outbound.channelSub.release().catch(() => undefined);
        peer.outbound.channelSub = null;
      }

      const channelId = randomUUID();
      const localState = this.buildLocalStateFields();
      const channelInput: SubscriptionInput<typeof meshChannelStream> = {
        channelId,
        serverId: this._selfServerId,
        pluginVersion: PLUGIN_VERSION,
        os: platform(),
        ...localState,
      };

      const sub = remoteClient.observePluginRpc(
        PLUGIN_ID,
        "mesh.channel",
        channelInput,
      );
      peer.outbound.channelSub = sub;
      peer.outbound.channelId = channelId;
      peer.outbound.welcomeReceived = false;

      let settled = false;
      let resolveWelcome!: () => void;
      let rejectWelcome!: (error: Error) => void;
      const welcomePromise = new Promise<void>((resolve, reject) => {
        resolveWelcome = () => {
          if (settled) return;
          settled = true;
          resolve();
        };
        rejectWelcome = (error: Error) => {
          if (settled) return;
          settled = true;
          reject(error);
        };
      });
      peer.outbound.rejectPendingWelcome = rejectWelcome;
      void welcomePromise.catch(() => undefined);
      void sub.ready.catch(() => undefined);

      welcomeTimer = setTimeout(() => {
        rejectWelcome(new Error(`Timed out waiting for welcome from ${peer.serverId}`));
      }, this.welcomeTimeoutMs);
      if (typeof welcomeTimer === "object" && "unref" in welcomeTimer) {
        welcomeTimer.unref();
      }

      peer.outbound.channelUnsub = sub.subscribe({
        snapshot: () => {},
        update: (message) => {
          if (
            peer.outbound.channelId !== channelId ||
            peer.outbound.client !== remoteClient
          ) {
            return;
          }
          if (message.type === "plugin.rpc.event") {
            const payload = message.payload as { event?: unknown } | undefined;
            const parsed = MeshChannelEventSchema.safeParse(payload?.event);
            if (!parsed.success) {
              return;
            }
            const event = parsed.data;
            if (event.type === "welcome") {
              if (event.serverId !== peer.serverId) {
                const mismatch = new Error(
                  `Peer identity mismatch: expected ${peer.serverId}, got ${event.serverId}`,
                );
                rejectWelcome(mismatch);
                void this.handleOutboundClosed(peer, remoteClient, mismatch.message);
                return;
              }
              peer.hasPlugin = true;
              if (event.label) {
                peer.label = event.label;
              }
              peer.enabledProviders = [...event.enabledProviders];
              peer.excludedProviders = [...event.excludedProviders];
              peer.knownPeerIds = [...event.knownPeerIds];
              peer.outbound.welcomeReceived = true;
              peer.outbound.retryKind = "none";
              peer.outbound.retryAttempts = 0;
              peer.lastSentStateSig = JSON.stringify(localState);
              this.ingestRemoteTopology(peer.serverId, event.topology, true);
              resolveWelcome();
              this.emitPeersChanged();
              void this.syncLocalPeerStateToPeers();
              return;
            }
            if (event.type === "peer_state") {
              if (event.label) {
                peer.label = event.label;
              }
              peer.enabledProviders = [...event.enabledProviders];
              peer.excludedProviders = [...event.excludedProviders];
              peer.knownPeerIds = [...event.knownPeerIds];
              const topologyChanged = this.ingestRemoteTopology(
                peer.serverId,
                event.topology,
                false,
              );
              if (topologyChanged) {
                void this.syncLocalPeerStateToPeers();
              }
              this.emitPeersChanged();
              return;
            }
            if (event.type === "rpc_request") {
              void this.dispatchReverseRpcRequest(
                peer,
                channelId,
                remoteClient,
                event,
              );
            }
            return;
          }
          if (message.type === "plugin.rpc.closed") {
            const payload = message.payload as { error?: string } | undefined;
            const reason = payload?.error || "Plugin channel closed";
            rejectWelcome(new Error(reason));
            void this.handleOutboundClosed(peer, remoteClient, reason);
          }
        },
        error: (err) => {
          const errorObj = err instanceof Error ? err : new Error(String(err));
          rejectWelcome(errorObj);
          void this.handleOutboundClosed(peer, remoteClient, redactError(errorObj));
        },
      });

      await Promise.all([sub.ready, welcomePromise]);
    } catch (error) {
      if (this.stopped) return;
      if (isPluginUnavailableError(error)) {
        if (!this.isInboundReady(peer)) {
          peer.hasPlugin = false;
        }
        await this.disconnectOutbound(peer);
        this.scheduleOutboundRetry(peer, "no_plugin");
        this.emitPeersChanged();
        return;
      }
      console.error(
        `[paseo-auth-sync] Peer probe failed for ${peer.serverId}: ${redactError(error)}`,
      );
      await this.disconnectOutbound(peer);
      this.scheduleOutboundRetry(peer, "transient");
      this.emitPeersChanged();
    } finally {
      peer.outbound.rejectPendingWelcome = null;
      if (welcomeTimer !== null) {
        clearTimeout(welcomeTimer);
      }
    }
  }

  private async dispatchReverseRpcRequest(
    peer: UnifiedPeerState,
    channelId: string,
    client: RoutedDaemonClient,
    request: { callId: string; method: MeshSyncRpcMethod; input: unknown },
  ): Promise<void> {
    let reply: RpcInput<typeof meshReplyRpc>;
    try {
      if (
        this.stopped ||
        peer.outbound.channelId !== channelId ||
        peer.outbound.client !== client
      ) {
        return;
      }
      const contract = MESH_SYNC_RPCS[request.method];
      const parsedInput = contract.input.safeParse(request.input);
      if (!parsedInput.success) {
        throw new Error(`Invalid input for ${request.method}`);
      }
      let output: unknown;
      if (request.method === "mesh.forward") {
        output = await this.handleMeshForward(
          parsedInput.data as RpcInput<typeof meshForwardRpc>,
        );
      } else {
        if (!this.reverseRpcHandler) {
          throw new Error("Reverse RPC handler is not registered");
        }
        const payloadInput = parsedInput.data as { fromServerId: string };
        if (payloadInput.fromServerId !== peer.serverId) {
          throw new Error(
            `Sender mismatch on ${request.method}: expected ${peer.serverId}`,
          );
        }
        output = await this.reverseRpcHandler(
          peer.serverId,
          request.method,
          parsedInput.data,
        );
      }
      reply = {
        channelId,
        callId: request.callId,
        ok: true,
        output,
      };
    } catch (error) {
      reply = {
        channelId,
        callId: request.callId,
        ok: false,
        error: redactError(error),
      };
    }

    if (
      this.stopped ||
      peer.outbound.channelId !== channelId ||
      peer.outbound.client !== client
    ) {
      return;
    }
    try {
      await client.invokePluginRpc(PLUGIN_ID, "mesh.reply", reply);
    } catch {
      console.warn("[paseo-auth-sync] Mesh reply delivery failed");
    }
  }

  private invokeViaInboundChannel<TOutput>(
    peer: UnifiedPeerState,
    method: MeshSyncRpcMethod,
    input: unknown,
  ): Promise<TOutput> {
    const inbound = peer.inbound;
    if (!inbound || inbound.signal.aborted) {
      return Promise.reject(new Error(`Peer ${peer.serverId} is not online`));
    }
    const callId = randomUUID();
    const channelId = inbound.channelId;

    return new Promise<TOutput>((resolve, reject) => {
      const timer = setTimeout(() => {
        const entry = this.pendingReverseCalls.get(callId);
        if (!entry) return;
        this.pendingReverseCalls.delete(callId);
        reject(
          new Error(
            `Reverse RPC ${method} to ${peer.serverId} timed out after ${this.reverseRpcTimeoutMs}ms`,
          ),
        );
      }, this.reverseRpcTimeoutMs);
      if (typeof timer === "object" && "unref" in timer) {
        timer.unref();
      }

      this.pendingReverseCalls.set(callId, {
        channelId,
        serverId: peer.serverId,
        method,
        resolve: resolve as (value: unknown) => void,
        reject,
        timer,
      });

      void inbound
        .push({
          type: "rpc_request",
          callId,
          method,
          input,
        })
        .catch((error) => {
          const entry = this.pendingReverseCalls.get(callId);
          if (!entry) return;
          this.pendingReverseCalls.delete(callId);
          clearTimeout(entry.timer);
          reject(
            error instanceof Error
              ? error
              : new Error(redactError(error)),
          );
        });
    });
  }

  private async handleOutboundClosed(
    peer: UnifiedPeerState,
    client: RoutedDaemonClient,
    reason: string,
  ): Promise<void> {
    if (this.stopped || peer.outbound.client !== client) {
      return;
    }
    const unavailable = isPluginUnavailableError(reason);
    await this.disconnectOutbound(peer);
    if (unavailable && !this.isInboundReady(peer)) {
      peer.hasPlugin = false;
    }
    if (!peer.outbound.inHostDirectory && !this.isInboundReady(peer)) {
      this.peers.delete(peer.serverId);
    } else if (peer.outbound.inHostDirectory && peer.outbound.hostOnline) {
      this.scheduleOutboundRetry(peer, unavailable ? "no_plugin" : "transient");
    }
    this.refreshSelfLinkStateAndRoutes();
    void this.syncLocalPeerStateToPeers();
    this.emitPeersChanged();
  }

  private scheduleOutboundRetry(
    peer: UnifiedPeerState,
    kind: "no_plugin" | "transient",
  ): void {
    if (this.stopped || !peer.outbound.hostOnline || !peer.outbound.inHostDirectory) {
      return;
    }
    if (peer.outbound.retryTimer !== null) {
      return;
    }
    if (peer.outbound.retryKind !== kind) {
      peer.outbound.retryKind = kind;
      peer.outbound.retryAttempts = 0;
    }
    const baseMs =
      kind === "no_plugin" ? this.noPluginRetryBaseMs : this.transientRetryBaseMs;
    const capMs = kind === "no_plugin" ? 300_000 : 30_000;
    const delayMs = Math.min(baseMs * 2 ** peer.outbound.retryAttempts, capMs);
    peer.outbound.retryAttempts += 1;

    peer.outbound.retryTimer = setTimeout(() => {
      peer.outbound.retryTimer = null;
      void this.probePeer(peer);
    }, delayMs);
    if (
      typeof peer.outbound.retryTimer === "object" &&
      "unref" in peer.outbound.retryTimer
    ) {
      peer.outbound.retryTimer.unref();
    }
  }

  private clearRetryTimer(peer: UnifiedPeerState): void {
    if (peer.outbound.retryTimer !== null) {
      clearTimeout(peer.outbound.retryTimer);
      peer.outbound.retryTimer = null;
    }
  }

  private async disconnectOutbound(peer: UnifiedPeerState): Promise<void> {
    const channelUnsub = peer.outbound.channelUnsub;
    const channelSub = peer.outbound.channelSub;
    const statusUnsub = peer.outbound.statusUnsub;
    const client = peer.outbound.client;
    const routeId = peer.outbound.routeId;
    const rejectPendingWelcome = peer.outbound.rejectPendingWelcome;

    peer.outbound.channelUnsub = null;
    peer.outbound.channelSub = null;
    peer.outbound.channelId = null;
    peer.outbound.statusUnsub = null;
    peer.outbound.rejectPendingWelcome = null;
    peer.outbound.welcomeReceived = false;
    peer.outbound.client = null;
    peer.outbound.routeId = null;
    if (!this.isInboundReady(peer)) {
      peer.lastSentStateSig = null;
    }

    rejectPendingWelcome?.(
      new Error(`Outbound link disconnected for ${peer.serverId}`),
    );
    channelUnsub?.();
    statusUnsub?.();
    if (channelSub) {
      await channelSub.release().catch(() => undefined);
    }
    if (client) {
      await client.close().catch(() => undefined);
    }
    if (routeId && this.localClient) {
      try {
        this.localClient.closeHostRoute(routeId);
      } catch {
        console.warn("[paseo-auth-sync] Failed to close peer route");
      }
    }
  }

  private rejectPendingReverseCallsForChannel(
    channelId: string,
    error: Error,
  ): void {
    for (const [callId, entry] of this.pendingReverseCalls.entries()) {
      if (entry.channelId === channelId) {
        this.pendingReverseCalls.delete(callId);
        clearTimeout(entry.timer);
        entry.reject(error);
      }
    }
  }

  private rejectAllPendingReverseCalls(error: Error): void {
    for (const [callId, entry] of this.pendingReverseCalls.entries()) {
      this.pendingReverseCalls.delete(callId);
      clearTimeout(entry.timer);
      entry.reject(error);
    }
  }

  private emitPeersChanged(): void {
    for (const listener of this.peerListeners) {
      listener();
    }
  }

  private emitProvidersChanged(): void {
    for (const listener of this.providerListeners) {
      listener();
    }
  }
}

export type { HostSummary };
