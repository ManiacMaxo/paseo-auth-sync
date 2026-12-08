import { randomUUID } from "node:crypto";
import { promises as fs } from "node:fs";
import { platform } from "node:os";
import { join } from "node:path";
import type { HostDirectory, HostSummary } from "@getpaseo/client";
import { createHostChannelTransport, createHostClient } from "@getpaseo/client/node";
import { PLUGIN_ID, PLUGIN_VERSION } from "../../shared/types";
import { resolvePaseoHome } from "../journal";
import { redactError } from "../redact";
import {
  type MeshTransport,
  type PeerDescriptor,
  type ProviderSnapshotEntry,
  isProviderActiveInSnapshot,
} from "./interface";

export interface LocalBootstrapInfo {
  listen: string;
  localCredential: string;
}

export interface RoutedDaemonClient {
  connect(): Promise<void>;
  close(): Promise<void>;
  getProvidersSnapshot(): Promise<{
    entries: Array<{ provider: string; enabled?: boolean; status: string }>;
  }>;
  invokePluginRpc(pluginId: string, method: string, input: unknown): Promise<unknown>;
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

export interface PaseoRelayTransportOptions {
  paseoHome?: string;
  env?: NodeJS.ProcessEnv;
  getExcludedProviders?: () => string[];
  bootstrapReader?: (paseoHome: string) => Promise<LocalBootstrapInfo>;
  clientFactory?: PaseoRelayClientFactory;
  noPluginRetryBaseMs?: number;
}

export async function readLocalPaseoBootstrap(
  paseoHome: string,
): Promise<LocalBootstrapInfo> {
  const pidPath = join(paseoHome, "paseo.pid");
  const credPath = join(paseoHome, "local-credential");

  const [pidRaw, credRaw] = await Promise.all([
    fs.readFile(pidPath, "utf8"),
    fs.readFile(credPath, "utf8"),
  ]);

  const pidParsed = JSON.parse(pidRaw) as { listen?: unknown };
  if (typeof pidParsed.listen !== "string" || !pidParsed.listen.trim()) {
    throw new Error("paseo.pid is missing a valid listen address");
  }

  const localCredential = credRaw.trim();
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
        localCredential: () => bootstrap.localCredential,
        reconnect: { enabled: true },
      });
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
          localClient as unknown as ReturnType<typeof createHostClient>,
          serverId,
          scopeId,
          routeId,
        ),
      });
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

interface PooledPeerState {
  serverId: string;
  label: string;
  online: boolean;
  hasPlugin: boolean;
  inHostDirectory: boolean;
  outboundHelloOk: boolean;
  inboundHelloOk: boolean;
  enabledProviders: string[];
  excludedProviders: string[];
  knownPeerIds: string[];
  client: RoutedDaemonClient | null;
  routeId: string | null;
  connecting: Promise<void> | null;
  noPluginRetries: number;
  retryTimer: ReturnType<typeof setTimeout> | null;
}

interface HelloWirePayload {
  serverId: string;
  label: string;
  pluginVersion: string;
  os: string;
  excludedProviders: string[];
  knownPeerIds: string[];
}

export class PaseoRelayTransport implements MeshTransport {
  private readonly paseoHome: string;
  private readonly getExcludedProviders: () => string[];
  private readonly bootstrapReader: (paseoHome: string) => Promise<LocalBootstrapInfo>;
  private readonly clientFactory: PaseoRelayClientFactory;
  private readonly noPluginRetryBaseMs: number;
  private localClient: LocalDaemonClient | null = null;
  private hostsSub: { release(): Promise<void> } | null = null;
  private hostsUnsub: (() => void) | null = null;
  private eventsSub: { release(): Promise<void> } | null = null;
  private eventsUnsub: (() => void) | null = null;
  private readonly peers = new Map<string, PooledPeerState>();
  private readonly peerListeners = new Set<() => void>();
  private readonly providerListeners = new Set<() => void>();
  private _selfServerId = "";
  private _selfLabel = "";
  private stopped = false;

  constructor(options: PaseoRelayTransportOptions = {}) {
    this.paseoHome = options.paseoHome ?? resolvePaseoHome(options.env);
    this.getExcludedProviders = options.getExcludedProviders ?? (() => []);
    this.bootstrapReader = options.bootstrapReader ?? readLocalPaseoBootstrap;
    this.clientFactory = options.clientFactory ?? createDefaultClientFactory();
    this.noPluginRetryBaseMs = options.noPluginRetryBaseMs ?? 30_000;
  }

  get selfServerId(): string {
    return this._selfServerId;
  }

  get selfLabel(): string {
    return this._selfLabel;
  }

  async start(): Promise<void> {
    this.stopped = false;
    const bootstrap = await this.bootstrapReader(this.paseoHome);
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

  async stop(): Promise<void> {
    this.stopped = true;
    this.hostsUnsub?.();
    this.hostsUnsub = null;
    this.eventsUnsub?.();
    this.eventsUnsub = null;

    const closePromises: Promise<void>[] = [];
    for (const peer of this.peers.values()) {
      if (peer.retryTimer !== null) {
        clearTimeout(peer.retryTimer);
        peer.retryTimer = null;
      }
      closePromises.push(this.disconnectPeer(peer));
    }
    await Promise.allSettled(closePromises);
    this.peers.clear();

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
    return [...this.peers.values()].map((peer) => ({
      serverId: peer.serverId,
      label: peer.label,
      online: peer.online,
      hasPlugin: peer.hasPlugin,
      mutualHello: peer.outboundHelloOk && peer.inboundHelloOk,
      inHostDirectory: peer.inHostDirectory,
      enabledProviders: [...peer.enabledProviders],
      excludedProviders: [...peer.excludedProviders],
      knownPeerIds: [...peer.knownPeerIds],
    }));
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
    const peer = this.peers.get(targetServerId);
    if (!peer || !peer.online) {
      throw new Error(`Peer ${targetServerId} is not online`);
    }
    const client = await this.ensurePeerConnected(peer);
    try {
      return (await client.invokePluginRpc(PLUGIN_ID, method, input)) as TOutput;
    } catch (error) {
      if (isPluginUnavailableError(error)) {
        peer.hasPlugin = false;
        peer.outboundHelloOk = false;
        this.scheduleNoPluginRetry(peer);
        this.emitPeersChanged();
      }
      throw error;
    }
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

  recordInboundHello(hello: {
    serverId: string;
    label: string;
    excludedProviders: string[];
    knownPeerIds: string[];
  }): void {
    let peer = this.peers.get(hello.serverId);
    if (!peer) {
      peer = {
        serverId: hello.serverId,
        label: hello.label || hello.serverId,
        online: false,
        hasPlugin: true,
        inHostDirectory: false,
        outboundHelloOk: false,
        inboundHelloOk: true,
        enabledProviders: [],
        excludedProviders: [...hello.excludedProviders],
        knownPeerIds: [...hello.knownPeerIds],
        client: null,
        routeId: null,
        connecting: null,
        noPluginRetries: 0,
        retryTimer: null,
      };
      this.peers.set(hello.serverId, peer);
    } else {
      peer.inboundHelloOk = true;
      peer.hasPlugin = true;
      peer.excludedProviders = [...hello.excludedProviders];
      peer.knownPeerIds = [...hello.knownPeerIds];
      if (hello.label) {
        peer.label = hello.label;
      }
    }

    if (peer.inHostDirectory && peer.online && !peer.outboundHelloOk && !this.stopped) {
      void this.probePeer(peer);
    }
    this.emitPeersChanged();
  }

  async broadcastHello(): Promise<void> {
    if (this.stopped) return;
    const payload = this.buildLocalHelloPayload();
    const targets = [...this.peers.values()].filter(
      (peer) => peer.inHostDirectory && peer.online && peer.hasPlugin,
    );
    await Promise.allSettled(
      targets.map(async (peer) => {
        try {
          const client = await this.ensurePeerConnected(peer);
          const response = (await client.invokePluginRpc(
            PLUGIN_ID,
            "mesh.hello",
            payload,
          )) as HelloWirePayload;
          peer.outboundHelloOk = true;
          peer.excludedProviders = Array.isArray(response.excludedProviders)
            ? [...response.excludedProviders]
            : [];
          peer.knownPeerIds = Array.isArray(response.knownPeerIds)
            ? [...response.knownPeerIds]
            : [];
        } catch (error) {
          if (isPluginUnavailableError(error)) {
            peer.hasPlugin = false;
            peer.outboundHelloOk = false;
            this.scheduleNoPluginRetry(peer);
          }
        }
      }),
    );
    this.emitPeersChanged();
  }

  private buildLocalHelloPayload(): HelloWirePayload {
    const knownPeerIds: string[] = [];
    for (const peer of this.peers.values()) {
      if (
        peer.inHostDirectory &&
        peer.serverId &&
        peer.serverId !== this._selfServerId
      ) {
        knownPeerIds.push(peer.serverId);
      }
    }
    return {
      serverId: this._selfServerId,
      label: this._selfLabel,
      pluginVersion: PLUGIN_VERSION,
      os: platform(),
      excludedProviders: this.getExcludedProviders(),
      knownPeerIds,
    };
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

      let peer = this.peers.get(host.serverId);
      if (!peer) {
        peer = {
          serverId: host.serverId,
          label,
          online: isOnline,
          hasPlugin: true,
          inHostDirectory: true,
          outboundHelloOk: false,
          inboundHelloOk: false,
          enabledProviders: [],
          excludedProviders: [],
          knownPeerIds: [],
          client: null,
          routeId: null,
          connecting: null,
          noPluginRetries: 0,
          retryTimer: null,
        };
        this.peers.set(host.serverId, peer);
      } else {
        peer.label = label;
        peer.inHostDirectory = true;
      }

      const wasOnline = peer.online;
      peer.online = isOnline;

      if (isOnline && (!wasOnline || !peer.client || !peer.outboundHelloOk)) {
        if (peer.retryTimer !== null) {
          clearTimeout(peer.retryTimer);
          peer.retryTimer = null;
        }
        peer.noPluginRetries = 0;
        probes.push(this.probePeer(peer));
      } else if (!isOnline && (wasOnline || peer.client)) {
        peer.outboundHelloOk = false;
        peer.inboundHelloOk = false;
        peer.enabledProviders = [];
        if (peer.retryTimer !== null) {
          clearTimeout(peer.retryTimer);
          peer.retryTimer = null;
        }
        probes.push(this.disconnectPeer(peer));
      }
    }

    for (const [serverId, peer] of this.peers.entries()) {
      if (!seenServerIds.has(serverId)) {
        peer.online = false;
        peer.inHostDirectory = false;
        peer.outboundHelloOk = false;
        if (peer.retryTimer !== null) {
          clearTimeout(peer.retryTimer);
          peer.retryTimer = null;
        }
        probes.push(this.disconnectPeer(peer));
        if (!peer.inboundHelloOk) {
          this.peers.delete(serverId);
        }
      }
    }

    await Promise.allSettled(probes);
    this.emitPeersChanged();
  }

  private async ensurePeerConnected(peer: PooledPeerState): Promise<RoutedDaemonClient> {
    if (peer.client) {
      return peer.client;
    }
    if (peer.connecting) {
      await peer.connecting;
      if (peer.client) return peer.client;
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
        if (this.stopped || !peer.online) {
          await remoteClient.close().catch(() => undefined);
          localClient.closeHostRoute(routeId);
          return;
        }
        peer.client = remoteClient;
        peer.routeId = routeId;
      } catch (error) {
        await remoteClient.close().catch(() => undefined);
        try {
          localClient.closeHostRoute(routeId);
        } catch {
        }
        throw error;
      }
    })();

    peer.connecting = connectWork;
    try {
      await connectWork;
    } finally {
      if (peer.connecting === connectWork) {
        peer.connecting = null;
      }
    }

    if (!peer.client) {
      throw new Error(`Routed client for ${peer.serverId} closed during connect`);
    }
    return peer.client;
  }

  private async probePeer(peer: PooledPeerState): Promise<void> {
    if (this.stopped || !peer.online) return;
    try {
      const remoteClient = await this.ensurePeerConnected(peer);
      const snapshot = await remoteClient.getProvidersSnapshot();
      peer.enabledProviders = snapshot.entries
        .map((entry) => ({
          id: entry.provider,
          enabled: entry.enabled === true,
          status: String(entry.status),
        }))
        .filter(isProviderActiveInSnapshot)
        .map((entry) => entry.id);

      const helloResponse = (await remoteClient.invokePluginRpc(
        PLUGIN_ID,
        "mesh.hello",
        this.buildLocalHelloPayload(),
      )) as HelloWirePayload;

      peer.hasPlugin = true;
      peer.noPluginRetries = 0;
      peer.outboundHelloOk = true;
      peer.excludedProviders = Array.isArray(helloResponse.excludedProviders)
        ? [...helloResponse.excludedProviders]
        : [];
      peer.knownPeerIds = Array.isArray(helloResponse.knownPeerIds)
        ? [...helloResponse.knownPeerIds]
        : [];
      if (helloResponse.label) {
        peer.label = helloResponse.label;
      }
      this.emitPeersChanged();
    } catch (error) {
      if (isPluginUnavailableError(error)) {
        peer.hasPlugin = false;
        peer.outboundHelloOk = false;
        this.scheduleNoPluginRetry(peer);
        this.emitPeersChanged();
        return;
      }
      console.error(
        `[paseo-auth-sync] Peer probe failed for ${peer.serverId}: ${redactError(error)}`,
      );
      await this.disconnectPeer(peer);
      this.emitPeersChanged();
    }
  }

  private scheduleNoPluginRetry(peer: PooledPeerState): void {
    if (this.stopped || !peer.online) return;
    if (peer.retryTimer !== null) return;
    const delayMs = Math.min(
      this.noPluginRetryBaseMs * 2 ** peer.noPluginRetries,
      300_000,
    );
    peer.noPluginRetries += 1;
    peer.retryTimer = setTimeout(() => {
      peer.retryTimer = null;
      void this.probePeer(peer);
    }, delayMs);
    if (typeof peer.retryTimer === "object" && "unref" in peer.retryTimer) {
      peer.retryTimer.unref();
    }
  }

  private async disconnectPeer(peer: PooledPeerState): Promise<void> {
    const client = peer.client;
    const routeId = peer.routeId;
    peer.client = null;
    peer.routeId = null;
    if (client) {
      await client.close().catch(() => undefined);
    }
    if (routeId && this.localClient) {
      try {
        this.localClient.closeHostRoute(routeId);
      } catch {
      }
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
