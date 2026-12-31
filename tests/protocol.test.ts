import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { HostDirectory } from "@getpaseo/client";
import type { SubscriptionEvent } from "@getpaseo/plugin";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  KeychainOverflowError,
  type ProviderAuthAdapter,
} from "../server/adapters/interface";
import { AdapterRegistry } from "../server/adapters/registry";
import { AuthJournal } from "../server/journal";
import { AuthSyncPluginEngine } from "../server/plugin";
import { compareRevision, computeDigestDiff } from "../server/protocol";
import { hashPayload } from "../server/redact";
import type {
  MeshTransport,
  PeerDescriptor,
  ProviderSnapshotEntry,
} from "../server/transport/interface";
import {
  type LocalDaemonClient,
  PaseoRelayTransport,
  type PluginRpcSubscription,
  type RoutedDaemonClient,
  createDefaultClientFactory,
  readLocalPaseoBootstrap,
} from "../server/transport/paseo-relay";
import type {
  meshChannelStream,
  meshDigestRpc,
  meshPeerStateRpc,
  meshPullRpc,
  meshPushRpc,
  meshRefreshRpc,
  meshReplyRpc,
} from "../shared/contracts";
import { DEFAULT_AUTH_SYNC_SETTINGS } from "../shared/settings";
import type { AuthRecordEnvelope, AuthRecordMeta } from "../shared/types";

function makeMeta(overrides: Partial<AuthRecordMeta> = {}): AuthRecordMeta {
  return {
    provider: "claude",
    slot: "default",
    kind: "oauth",
    generation: 1,
    updatedAtMs: 1_000,
    expiresAtMs: 10_000,
    hasRefreshToken: true,
    originServerId: "srv_A",
    accountFingerprint: "fp1",
    payloadHash: "hash_A",
    source: "refresh",
    ...overrides,
  };
}

class FakeAdapter implements ProviderAuthAdapter {
  readonly providerId: string;
  records: AuthRecordEnvelope[] = [];
  written: AuthRecordEnvelope[] = [];
  refreshed: AuthRecordEnvelope | null = null;
  onRefresh?: (current: AuthRecordEnvelope) => Promise<AuthRecordEnvelope | null>;
  suppressed = false;

  constructor(providerId: string) {
    this.providerId = providerId;
  }

  isSuppressed(): boolean {
    return this.suppressed;
  }

  async readAll(): Promise<AuthRecordEnvelope[]> {
    return structuredClone(this.records);
  }

  async writeSlot(envelope: AuthRecordEnvelope): Promise<void> {
    this.written.push(structuredClone(envelope));
    const idx = this.records.findIndex((r) => r.meta.slot === envelope.meta.slot);
    if (idx >= 0) this.records[idx] = structuredClone(envelope);
    else this.records.push(structuredClone(envelope));
  }

  async refreshSlot(current: AuthRecordEnvelope): Promise<AuthRecordEnvelope | null> {
    if (this.onRefresh) {
      return this.onRefresh(current);
    }
    return this.refreshed ? structuredClone(this.refreshed) : null;
  }

  watch(): () => void {
    return () => undefined;
  }
}

interface MockChannelController {
  input: unknown;
  pushEvent: (event: SubscriptionEvent<typeof meshChannelStream>) => void;
  closeWith: (error?: string) => void;
}

async function waitForCondition(
  predicate: () => boolean,
  timeoutMs = 2_000,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() >= deadline) {
      throw new Error("Timed out waiting for condition");
    }
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

function makeIdleLocalClient(serverId: string): LocalDaemonClient {
  const directory: HostDirectory = {
    self: { serverId, label: serverId },
    hosts: [],
  };
  return {
    connect: async () => undefined,
    close: async () => undefined,
    getProvidersSnapshot: async () => ({ entries: [] }),
    invokePluginRpc: async () => ({}),
    observePluginRpc: () => {
      throw new Error("The idle local client has no plugin channel");
    },
    observeHosts: () => ({
      ready: Promise.resolve({ ...directory, subscriptionId: "hosts" }),
      subscribe: () => () => undefined,
      release: async () => undefined,
    }),
    openHostRoute: async () => "route",
    closeHostRoute: () => undefined,
    observeEvents: () => ({
      subscribe: () => () => undefined,
      release: async () => undefined,
    }),
  };
}

describe("protocol compareRevision and digest diff", () => {
  it("prevents equal-payload rollback (A@gen1 -> B@gen2 -> A@gen3)", () => {
    const aGen1 = makeMeta({ generation: 1, payloadHash: "hash_A", updatedAtMs: 100 });
    const bGen2 = makeMeta({ generation: 2, payloadHash: "hash_B", updatedAtMs: 200 });
    const aGen3 = makeMeta({ generation: 3, payloadHash: "hash_A", updatedAtMs: 300 });

    expect(compareRevision(aGen1, undefined)).toBe("apply");
    expect(compareRevision(aGen3, aGen1)).toBe("advance_meta_only");
    expect(compareRevision(aGen1, aGen3)).toBe("ignore");
    expect(compareRevision(bGen2, aGen3)).toBe("ignore");
    expect(compareRevision(aGen3, bGen2)).toBe("apply");
  });

  it("breaks ties by oauth expiresAtMs, updatedAtMs, then lowest ASCII originServerId", () => {
    const base = makeMeta({
      generation: 5,
      expiresAtMs: 10_000,
      updatedAtMs: 2_000,
      originServerId: "srv_B",
      payloadHash: "hash_1",
    });

    expect(
      compareRevision(
        makeMeta({ ...base, expiresAtMs: 20_000, payloadHash: "hash_2" }),
        base,
      ),
    ).toBe("apply");
    expect(
      compareRevision(
        makeMeta({ ...base, updatedAtMs: 3_000, payloadHash: "hash_2" }),
        base,
      ),
    ).toBe("apply");
    expect(
      compareRevision(
        makeMeta({ ...base, originServerId: "srv_A", payloadHash: "hash_2" }),
        base,
      ),
    ).toBe("apply");
    expect(
      compareRevision(
        makeMeta({ ...base, originServerId: "srv_C", payloadHash: "hash_2" }),
        base,
      ),
    ).toBe("ignore");
  });

  it("computes digest diff with pull, push, and advanceMetaOnly sets", () => {
    const local = [
      makeMeta({ slot: "s1", generation: 1, payloadHash: "h1" }),
      makeMeta({ slot: "s2", generation: 4, payloadHash: "h2" }),
      makeMeta({ slot: "s3", generation: 1, payloadHash: "h3" }),
    ];
    const remote = [
      makeMeta({ slot: "s1", generation: 2, payloadHash: "h1_new" }),
      makeMeta({ slot: "s2", generation: 2, payloadHash: "h2_old" }),
      makeMeta({ slot: "s3", generation: 3, payloadHash: "h3" }),
    ];

    const diff = computeDigestDiff(local, remote);
    expect(diff.toPull).toEqual([{ provider: "claude", slot: "s1" }]);
    expect(diff.toPush).toEqual([{ provider: "claude", slot: "s2" }]);
    expect(diff.advanceMetaOnly.map((m) => [m.slot, m.generation])).toEqual([
      ["s3", 3],
    ]);
  });
});

describe("PaseoRelayTransport", () => {
  const tempDirs: string[] = [];

  afterEach(async () => {
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop()!;
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("reads paseo.pid and local-credential from PASEO_HOME", async () => {
    const dir = await mkdtemp(join(tmpdir(), "paseo-bootstrap-"));
    tempDirs.push(dir);
    await writeFile(
      join(dir, "paseo.pid"),
      JSON.stringify({ pid: 1234, listen: "127.0.0.1:6767" }),
      "utf8",
    );
    await writeFile(
      join(dir, "local-credential"),
      "token_value_for_test_12345678901234567890123\n",
      "utf8",
    );

    const info = await readLocalPaseoBootstrap(dir);
    expect(info).toEqual({
      listen: "127.0.0.1:6767",
      localCredential: "token_value_for_test_12345678901234567890123",
    });
  });

  it("waits for paseo.pid to publish a listen address before it connects", async () => {
    const dir = await mkdtemp(join(tmpdir(), "paseo-bootstrap-"));
    tempDirs.push(dir);
    const pidPath = join(dir, "paseo.pid");
    await writeFile(pidPath, JSON.stringify({ pid: 1234, listen: null }), "utf8");
    await writeFile(join(dir, "local-credential"), "test-credential\n", "utf8");

    const connectedListens: string[] = [];
    const bootstrapReader = vi.fn(readLocalPaseoBootstrap);
    const transport = new PaseoRelayTransport({
      paseoHome: dir,
      bootstrapReader,
      bootstrapRetryBaseMs: 5,
      clientFactory: {
        createLocalClient: (bootstrap) => {
          connectedListens.push(bootstrap.listen);
          return makeIdleLocalClient("srv_A");
        },
        createRemoteClient: () => {
          throw new Error("No peers exist in this test");
        },
      },
    });

    const started = transport.start();
    await waitForCondition(() => bootstrapReader.mock.calls.length >= 3);
    expect(connectedListens).toEqual([]);

    await writeFile(
      pidPath,
      JSON.stringify({ pid: 1234, listen: "127.0.0.1:6767" }),
      "utf8",
    );
    await started;

    expect(connectedListens).toEqual(["127.0.0.1:6767"]);
    expect(transport.selfServerId).toBe("srv_A");
    await transport.stop();
  });

  it("cancels a pending startup when the engine stops", async () => {
    const dir = await mkdtemp(join(tmpdir(), "paseo-bootstrap-"));
    tempDirs.push(dir);
    const bootstrapReader = vi.fn(async () => {
      throw new Error("paseo.pid is missing a valid listen address");
    });
    const createLocalClient = vi.fn(() => makeIdleLocalClient("srv_A"));
    const adapter = new FakeAdapter("claude");
    const watch = vi.spyOn(adapter, "watch");
    const engine = new AuthSyncPluginEngine({
      transport: new PaseoRelayTransport({
        paseoHome: dir,
        bootstrapReader,
        bootstrapRetryBaseMs: 60_000,
        clientFactory: {
          createLocalClient,
          createRemoteClient: () => {
            throw new Error("No peers exist in this test");
          },
        },
      }),
      adapters: new AdapterRegistry([adapter]),
      journal: new AuthJournal(join(dir, "journal.json")),
    });

    const started = engine.start();
    await waitForCondition(() => bootstrapReader.mock.calls.length === 1);
    await engine.stop();
    await started;

    expect(createLocalClient).not.toHaveBeenCalled();
    expect(watch).not.toHaveBeenCalled();
    expect(bootstrapReader).toHaveBeenCalledTimes(1);
  });

  it("passes unix://, tcp://, and host:port listen addresses directly to createHostClient", () => {
    const calls: string[] = [];
    const fakeCreator = vi.fn((connection: string) => {
      calls.push(connection);
      return {};
    });
    const factory = createDefaultClientFactory(
      fakeCreator as unknown as Parameters<typeof createDefaultClientFactory>[0],
    );

    factory.createLocalClient({
      listen: "unix:///var/run/paseo/daemon.sock",
      localCredential: "cred-1",
    });
    factory.createLocalClient({
      listen: "tcp://127.0.0.1:6767",
      localCredential: "cred-2",
    });
    factory.createLocalClient({
      listen: "127.0.0.1:6767",
      localCredential: "cred-3",
    });

    expect(calls).toEqual([
      "unix:///var/run/paseo/daemon.sock",
      "tcp://127.0.0.1:6767",
      "127.0.0.1:6767",
    ]);
  });

  it("opens outbound mesh.channel, handles inbound channel, syncs state updates, and marks no_plugin", async () => {
    let hostObserver:
      | {
          snapshot(directory: HostDirectory): void;
          update(message: { type: string; payload?: unknown }): void;
        }
      | undefined;
    let eventObserver:
      | {
          snapshot(snapshot: unknown): void;
          update(message: { type: string; payload?: unknown }): void;
        }
      | undefined;
    const eventsRelease = vi.fn(async () => undefined);
    const observeEvents = vi.fn(() => ({
      subscribe(observer: {
        snapshot(snapshot: unknown): void;
        update(message: { type: string; payload?: unknown }): void;
      }) {
        eventObserver = observer;
        return () => undefined;
      },
      release: eventsRelease,
    }));

    const channelOpens: Array<{
      serverId: string;
      input: { knownPeerIds: string[]; excludedProviders: string[]; enabledProviders: string[] };
    }> = [];
    const outboundPeerStates: Array<{
      serverId: string;
      input: { knownPeerIds: string[]; excludedProviders: string[]; enabledProviders: string[] };
    }> = [];
    const channelsByPeer = new Map<string, MockChannelController>();
    const closedRoutes: string[] = [];
    const closedRemoteClients: string[] = [];

    const initialDirectory: HostDirectory = {
      self: { serverId: "srv_A", label: "Host A" },
      hosts: [
        {
          registrationId: "reg-b",
          serverId: "srv_B",
          label: "Host B",
          source: { id: "manual", key: "b" },
          metadata: {},
          enabled: true,
          status: "online",
          targetDescription: "relay://example",
          lastOnlineAt: null,
          nextRetryAt: null,
          error: null,
        },
        {
          registrationId: "reg-c",
          serverId: "srv_C",
          label: "Host C",
          source: { id: "manual", key: "c" },
          metadata: {},
          enabled: true,
          status: "online",
          targetDescription: "relay://example",
          lastOnlineAt: null,
          nextRetryAt: null,
          error: null,
        },
      ],
    };

    const localClient: LocalDaemonClient = {
      connect: vi.fn(async () => undefined),
      close: vi.fn(async () => undefined),
      getProvidersSnapshot: vi.fn(async () => ({
        entries: [
          { provider: "claude", enabled: true, status: "ready" },
          { provider: "pi", enabled: true, status: "error" },
          { provider: "antigravity", enabled: true, status: "unavailable" },
          { provider: "mistral-vibe", enabled: false, status: "ready" },
        ],
      })),
      invokePluginRpc: vi.fn(async () => ({})),
      observePluginRpc: vi.fn(),
      observeHosts: () => ({
        ready: Promise.resolve({ ...initialDirectory, subscriptionId: "sub-1" }),
        subscribe(observer) {
          hostObserver = observer;
          return () => undefined;
        },
        release: vi.fn(async () => undefined),
      }),
      openHostRoute: vi.fn(async (serverId) => `route-${serverId}`),
      closeHostRoute: vi.fn((routeId) => {
        closedRoutes.push(routeId);
      }),
      observeEvents,
    };

    const transport = new PaseoRelayTransport({
      bootstrapReader: async () => ({
        listen: "127.0.0.1:6767",
        localCredential: "fake-local-cred",
      }),
      noPluginRetryBaseMs: 60_000,
      clientFactory: {
        createLocalClient: () => localClient,
        createRemoteClient: (_local, serverId): RoutedDaemonClient => ({
          connect: async () => undefined,
          close: async () => {
            closedRemoteClients.push(serverId);
          },
          getProvidersSnapshot: async () => ({ entries: [] }),
          invokePluginRpc: async (_pluginId, method, input) => {
            if (method === "mesh.peer_state") {
              outboundPeerStates.push({
                serverId,
                input: input as {
                  knownPeerIds: string[];
                  excludedProviders: string[];
                  enabledProviders: string[];
                },
              });
              return { accepted: true };
            }
            return { ok: true };
          },
          observePluginRpc: (_pluginId, method, input): PluginRpcSubscription => {
            expect(method).toBe("mesh.channel");
            let observerRef:
              | {
                  snapshot(snapshot: { subscriptionId: string }): void;
                  update(message: { type: string; payload?: unknown }): void;
                  error?(error: unknown): void;
                }
              | undefined;
            const subId = `sub-${serverId}`;
            const ready = new Promise<{ subscriptionId: string }>((resolve, reject) => {
              queueMicrotask(() => {
                if (serverId === "srv_C") {
                  const err = new Error("Plugin is not available");
                  observerRef?.error?.(err);
                  reject(err);
                  return;
                }
                channelOpens.push({
                  serverId,
                  input: input as {
                    knownPeerIds: string[];
                    excludedProviders: string[];
                    enabledProviders: string[];
                  },
                });
                const controller: MockChannelController = {
                  input,
                  pushEvent: (event) => {
                    observerRef?.update({
                      type: "plugin.rpc.event",
                      payload: { subscriptionId: subId, event },
                    });
                  },
                  closeWith: (error) => {
                    observerRef?.update({
                      type: "plugin.rpc.closed",
                      payload: { subscriptionId: subId, ...(error ? { error } : {}) },
                    });
                  },
                };
                channelsByPeer.set(serverId, controller);
                observerRef?.snapshot({ subscriptionId: subId });
                resolve({ subscriptionId: subId });
                controller.pushEvent({
                  type: "welcome",
                  serverId: "srv_B",
                  label: "Host B",
                  pluginVersion: "0.2.0",
                  os: "linux",
                  enabledProviders: ["claude"],
                  excludedProviders: [],
                  knownPeerIds: ["srv_A"],
                });
              });
            });
            return {
              ready,
              subscribe(observer) {
                observerRef = observer;
                return () => {
                  observerRef = undefined;
                };
              },
              release: async () => undefined,
            };
          },
        }),
      },
    });

    let providerUpdates = 0;
    transport.onProvidersChanged(() => {
      providerUpdates += 1;
    });

    await transport.start();
    expect(observeEvents).toHaveBeenCalledWith(["providers_snapshot_update"]);
    eventObserver?.update({ type: "providers_snapshot_update", payload: {} });
    expect(providerUpdates).toBe(1);

    const localProviders = await transport.listLocalProviders();
    expect(localProviders.map((p) => `${p.id}:${p.enabled}:${p.status}`)).toEqual([
      "claude:true:ready",
      "pi:true:error",
      "antigravity:true:unavailable",
      "mistral-vibe:false:ready",
    ]);

    const peersAfterStart = transport.listPeers();
    const peerB = peersAfterStart.find((p) => p.serverId === "srv_B");
    const peerC = peersAfterStart.find((p) => p.serverId === "srv_C");
    expect(peerB?.enabledProviders).toEqual(["claude"]);
    expect(peerB?.hasPlugin).toBe(true);
    expect(peerB?.channelReady).toBe(true);
    expect(peerB?.linkDirection).toBe("outbound");
    expect(peerC?.hasPlugin).toBe(false);
    expect(peerC?.channelReady).toBe(false);
    expect(peerC?.linkDirection).toBe("none");

    expect(channelOpens[0].input.enabledProviders).toEqual(["claude", "pi"]);
    expect(channelOpens[0].input.knownPeerIds).not.toContain("srv_C");

    const inboundAbort = new AbortController();
    const inboundEvents: SubscriptionEvent<typeof meshChannelStream>[] = [];
    transport.handleMeshChannel(
      {
        channelId: "ch-in-1",
        serverId: "srv_INBOUND",
        label: "Inbound Peer",
        pluginVersion: "0.2.0",
        os: "linux",
        enabledProviders: ["claude"],
        excludedProviders: [],
        knownPeerIds: ["srv_A"],
      },
      {
        push: async (event) => {
          inboundEvents.push(event);
        },
        signal: inboundAbort.signal,
      },
    );

    await waitForCondition(() => inboundEvents.length >= 1);
    expect(inboundEvents[0].type).toBe("welcome");
    const inboundPeer = transport
      .listPeers()
      .find((p) => p.serverId === "srv_INBOUND");
    expect(inboundPeer?.channelReady).toBe(true);
    expect(inboundPeer?.linkDirection).toBe("inbound");
    expect(inboundPeer?.inHostDirectory).toBe(false);

    await waitForCondition(() =>
      outboundPeerStates.some(
        (call) =>
          call.serverId === "srv_B" &&
          call.input.knownPeerIds.includes("srv_INBOUND"),
      ),
    );

    outboundPeerStates.length = 0;
    inboundEvents.length = 0;
    await transport.updateLocalPeerState({
      enabledProviders: ["claude"],
      excludedProviders: ["pi"],
    });
    expect(outboundPeerStates).toHaveLength(1);
    expect(outboundPeerStates[0].input.excludedProviders).toEqual(["pi"]);
    expect(inboundEvents).toHaveLength(1);
    expect(inboundEvents[0]).toMatchObject({
      type: "peer_state",
      excludedProviders: ["pi"],
    });

    inboundAbort.abort();
    await waitForCondition(
      () => !transport.listPeers().some((p) => p.serverId === "srv_INBOUND"),
    );

    hostObserver?.update({
      type: "hosts.changed",
      payload: {
        directory: {
          ...initialDirectory,
          hosts: [
            { ...initialDirectory.hosts[0], status: "offline" },
            initialDirectory.hosts[1],
          ],
        },
      },
    });
    await waitForCondition(() => closedRemoteClients.includes("srv_B"));
    expect(closedRoutes).toContain("route-srv_B");

    await transport.stop();
    expect(eventsRelease).toHaveBeenCalledTimes(1);
  });

  it("handles reverse RPC calls, timeouts, aborts, spoof checks, reconnect races, dual links, and retry recovery", async () => {
    vi.useFakeTimers();
    try {
      let hostObserver:
        | {
            snapshot(directory: HostDirectory): void;
            update(message: { type: string; payload?: unknown }): void;
          }
        | undefined;
      let bOpens = 0;
      let bRejectNext = false;
      const bReplies: Array<{ ok: boolean; error?: string; output?: unknown }> = [];
      const bInvokeMock = vi.fn(async (_pluginId: string, method: string, input: unknown) => {
        if (method === "mesh.reply") {
          bReplies.push(input as { ok: boolean; error?: string; output?: unknown });
          return { accepted: true };
        }
        if (method === "mesh.digest") {
          return { serverId: "srv_B", records: [], requestedSlots: [] };
        }
        return { accepted: true };
      });
      const bChannels: MockChannelController[] = [];

      const directory: HostDirectory = {
        self: { serverId: "srv_A", label: "Host A" },
        hosts: [
          {
            registrationId: "reg-b",
            serverId: "srv_B",
            label: "Host B",
            source: { id: "manual", key: "b" },
            metadata: {},
            enabled: true,
            status: "online",
            targetDescription: "relay://example",
            lastOnlineAt: null,
            nextRetryAt: null,
            error: null,
          },
        ],
      };

      const localClient: LocalDaemonClient = {
        connect: vi.fn(async () => undefined),
        close: vi.fn(async () => undefined),
        getProvidersSnapshot: vi.fn(async () => ({
          entries: [{ provider: "claude", enabled: true, status: "ready" }],
        })),
        invokePluginRpc: vi.fn(async () => ({})),
        observePluginRpc: vi.fn(),
        observeHosts: () => ({
          ready: Promise.resolve({ ...directory, subscriptionId: "sub-1" }),
          subscribe(observer) {
            hostObserver = observer;
            return () => undefined;
          },
          release: vi.fn(async () => undefined),
        }),
        openHostRoute: vi.fn(async (serverId) => `route-${serverId}`),
        closeHostRoute: vi.fn(),
        observeEvents: () => ({
          subscribe: () => () => undefined,
          release: vi.fn(async () => undefined),
        }),
      };

      const transport = new PaseoRelayTransport({
        bootstrapReader: async () => ({
          listen: "127.0.0.1:6767",
          localCredential: "fake",
        }),
        transientRetryBaseMs: 100,
        reverseRpcTimeoutMs: 500,
        clientFactory: {
          createLocalClient: () => localClient,
          createRemoteClient: (): RoutedDaemonClient => ({
            connect: async () => undefined,
            close: async () => undefined,
            getProvidersSnapshot: async () => ({ entries: [] }),
            invokePluginRpc: bInvokeMock,
            observePluginRpc: (_pluginId, _method, input): PluginRpcSubscription => {
              let observerRef:
                | {
                    snapshot(snapshot: { subscriptionId: string }): void;
                    update(message: { type: string; payload?: unknown }): void;
                    error?(error: unknown): void;
                  }
                | undefined;
              const subId = `sub-b-${++bOpens}`;
              const ready = new Promise<{ subscriptionId: string }>((resolve, reject) => {
                queueMicrotask(() => {
                  if (bRejectNext) {
                    bRejectNext = false;
                    const err = new Error("transient drop");
                    observerRef?.error?.(err);
                    reject(err);
                    return;
                  }
                  const controller: MockChannelController = {
                    input,
                    pushEvent: (event) => {
                      observerRef?.update({
                        type: "plugin.rpc.event",
                        payload: { subscriptionId: subId, event },
                      });
                    },
                    closeWith: (error) => {
                      observerRef?.update({
                        type: "plugin.rpc.closed",
                        payload: { subscriptionId: subId, ...(error ? { error } : {}) },
                      });
                    },
                  };
                  bChannels.push(controller);
                  observerRef?.snapshot({ subscriptionId: subId });
                  resolve({ subscriptionId: subId });
                  controller.pushEvent({
                    type: "welcome",
                    serverId: "srv_B",
                    label: "Host B",
                    pluginVersion: "0.2.0",
                    os: "linux",
                    enabledProviders: ["claude"],
                    excludedProviders: [],
                    knownPeerIds: ["srv_A"],
                  });
                });
              });
              return {
                ready,
                subscribe(observer) {
                  observerRef = observer;
                  return () => {
                    observerRef = undefined;
                  };
                },
                release: async () => undefined,
              };
            },
          }),
        },
      });

      const reverseHandler = vi.fn(async () => ({
        serverId: "srv_A",
        records: [],
        requestedSlots: [],
      }));
      transport.setReverseRpcHandler(reverseHandler);

      await transport.start();
      await vi.advanceTimersByTimeAsync(1);
      expect(bChannels).toHaveLength(1);

      const channelId = (bChannels[0].input as { channelId: string }).channelId;
      bChannels[0].pushEvent({
        type: "rpc_request",
        callId: "spoof-1",
        method: "mesh.digest",
        input: { fromServerId: "srv_OTHER", records: [] },
      });
      await vi.advanceTimersByTimeAsync(1);
      expect(bReplies).toHaveLength(1);
      expect(bReplies[0].ok).toBe(false);
      expect(bReplies[0].error).toContain("Sender mismatch");
      expect(reverseHandler).not.toHaveBeenCalled();

      const c1Abort = new AbortController();
      const c1Events: SubscriptionEvent<typeof meshChannelStream>[] = [];
      transport.handleMeshChannel(
        {
          channelId: "c1",
          serverId: "srv_C",
          label: "Host C",
          pluginVersion: "0.2.0",
          os: "linux",
          enabledProviders: ["claude"],
          excludedProviders: [],
          knownPeerIds: ["srv_A"],
        },
        {
          push: async (event) => {
            c1Events.push(event);
          },
          signal: c1Abort.signal,
        },
      );

      const timeoutPromise = expect(
        transport.invoke("srv_C", "mesh.digest", {
          fromServerId: "srv_A",
          records: [],
        }),
      ).rejects.toThrow("timed out");
      await vi.advanceTimersByTimeAsync(501);
      await timeoutPromise;

      const c2Abort = new AbortController();
      const c2Events: SubscriptionEvent<typeof meshChannelStream>[] = [];
      transport.handleMeshChannel(
        {
          channelId: "c2",
          serverId: "srv_C",
          label: "Host C",
          pluginVersion: "0.2.0",
          os: "linux",
          enabledProviders: ["claude"],
          excludedProviders: [],
          knownPeerIds: ["srv_A"],
        },
        {
          push: async (event) => {
            c2Events.push(event);
          },
          signal: c2Abort.signal,
        },
      );

      c1Abort.abort();
      await vi.advanceTimersByTimeAsync(1);
      const peerCAfterRace = transport
        .listPeers()
        .find((p) => p.serverId === "srv_C");
      expect(peerCAfterRace?.channelReady).toBe(true);
      expect(peerCAfterRace?.linkDirection).toBe("inbound");

      const abortedCallPromise = expect(
        transport.invoke("srv_C", "mesh.digest", {
          fromServerId: "srv_A",
          records: [],
        }),
      ).rejects.toThrow("Inbound channel closed");
      c2Abort.abort();
      await vi.advanceTimersByTimeAsync(1);
      await abortedCallPromise;

      const bInboundAbort = new AbortController();
      const bInboundEvents: SubscriptionEvent<typeof meshChannelStream>[] = [];
      transport.handleMeshChannel(
        {
          channelId: "b-in-1",
          serverId: "srv_B",
          label: "Host B",
          pluginVersion: "0.2.0",
          os: "linux",
          enabledProviders: ["claude"],
          excludedProviders: [],
          knownPeerIds: ["srv_A"],
        },
        {
          push: async (event) => {
            bInboundEvents.push(event);
          },
          signal: bInboundAbort.signal,
        },
      );

      expect(
        transport.listPeers().find((p) => p.serverId === "srv_B")?.linkDirection,
      ).toBe("both");

      await transport.invoke("srv_B", "mesh.digest", {
        fromServerId: "srv_A",
        records: [],
      });
      expect(bInvokeMock).toHaveBeenCalledWith(
        "paseo-auth-sync",
        "mesh.digest",
        expect.anything(),
      );

      bRejectNext = true;
      bChannels[0].closeWith("Plugin reloaded");
      await vi.advanceTimersByTimeAsync(1);

      const peerBDowngraded = transport
        .listPeers()
        .find((p) => p.serverId === "srv_B");
      expect(peerBDowngraded?.channelReady).toBe(true);
      expect(peerBDowngraded?.linkDirection).toBe("inbound");

      const reversePromise = transport.invoke<
        { fromServerId: string; records: [] },
        { serverId: string; records: []; requestedSlots: [] }
      >("srv_B", "mesh.digest", { fromServerId: "srv_A", records: [] });
      await vi.advanceTimersByTimeAsync(1);
      const reqEvent = bInboundEvents.find((e) => e.type === "rpc_request");
      expect(reqEvent).toBeDefined();
      if (reqEvent && reqEvent.type === "rpc_request") {
        expect(
          transport.handleMeshReply({
            channelId: "b-in-1",
            callId: reqEvent.callId,
            ok: true,
            output: { serverId: "srv_B", records: [], requestedSlots: [] },
          }),
        ).toEqual({ accepted: true });
      }
      expect(await reversePromise).toEqual({
        serverId: "srv_B",
        records: [],
        requestedSlots: [],
      });

      await vi.advanceTimersByTimeAsync(101);
      await vi.advanceTimersByTimeAsync(201);
      expect(bOpens).toBeGreaterThanOrEqual(3);
      expect(
        transport.listPeers().find((p) => p.serverId === "srv_B")?.linkDirection,
      ).toBe("both");

      hostObserver?.update({
        type: "hosts.changed",
        payload: {
          directory: {
            ...directory,
            hosts: [],
          },
        },
      });
      bInboundAbort.abort();
      await vi.advanceTimersByTimeAsync(1);
      expect(transport.listPeers()).toHaveLength(0);
      expect(channelId).toBeTruthy();

      await transport.stop();
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("AuthSyncPluginEngine security and hook fail-open", () => {
  const tempDirs: string[] = [];

  afterEach(async () => {
    vi.useRealTimers();
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop()!;
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("enforces provider boundaries on mesh.pull, redacts UI status, wires reverse RPC handler, and fails open on agent.open.before", async () => {
    const dir = await mkdtemp(join(tmpdir(), "paseo-engine-"));
    tempDirs.push(dir);
    const journal = new AuthJournal(join(dir, "journal.json"));

    const claudeAdapter = new FakeAdapter("claude");
    const piAdapter = new FakeAdapter("pi");

    const claudePayload = {
      claudeAiOauth: {
        accessToken: "sk-ant-secret-access-token-9999999999",
        refreshToken: "sk-ant-secret-refresh-token-8888888888",
        expiresAt: 1_500,
      },
    };
    claudeAdapter.records = [
      {
        meta: {
          provider: "claude",
          slot: "default",
          kind: "oauth",
          generation: 2,
          updatedAtMs: 1_000,
          expiresAtMs: 1_500,
          hasRefreshToken: true,
          originServerId: "srv_B",
          accountFingerprint: "fp-claude",
          payloadHash: hashPayload(claudePayload),
          source: "import",
        },
        payload: claudePayload,
      },
    ];

    const piPayload = { type: "api_key", key: "sk-pi-secret-value-7777777777" };
    piAdapter.records = [
      {
        meta: {
          provider: "pi",
          slot: "zai",
          kind: "api_key",
          generation: 1,
          updatedAtMs: 1_000,
          hasRefreshToken: false,
          originServerId: "srv_B",
          accountFingerprint: "",
          payloadHash: hashPayload(piPayload),
          source: "import",
        },
        payload: piPayload,
      },
    ];

    const peers: PeerDescriptor[] = [
      {
        serverId: "srv_A",
        label: "Leader A",
        online: true,
        hasPlugin: true,
        channelReady: true,
        linkDirection: "inbound",
        enabledProviders: ["claude"],
        excludedProviders: [],
        knownPeerIds: ["srv_B"],
      },
    ];

    const invokeMock = vi.fn(async (_target: string, method: string) => {
      if (method === "mesh.digest") {
        return { serverId: "srv_A", records: [], requestedSlots: [] };
      }
      if (method === "mesh.push") {
        return { serverId: "srv_A", results: [] };
      }
      if (method === "mesh.refresh") {
        await new Promise((resolve) => setTimeout(resolve, 150));
        return { envelope: null, status: "error" };
      }
      return {};
    });

    let registeredReverseHandler:
      | ((fromServerId: string, method: "mesh.digest" | "mesh.pull" | "mesh.push" | "mesh.refresh", input: unknown) => Promise<unknown>)
      | undefined;

    const transport: MeshTransport = {
      selfServerId: "srv_B",
      selfLabel: "Follower B",
      start: async () => undefined,
      stop: async () => undefined,
      listPeers: () => peers,
      listLocalProviders: async (): Promise<ProviderSnapshotEntry[]> => [
        { id: "claude", enabled: true, status: "ready" },
        { id: "pi", enabled: true, status: "ready" },
      ],
      invoke: invokeMock as MeshTransport["invoke"],
      onPeersChanged: () => () => undefined,
      onProvidersChanged: () => () => undefined,
      setReverseRpcHandler: (handler) => {
        registeredReverseHandler = handler;
      },
    };

    const engine = new AuthSyncPluginEngine({
      transport,
      adapters: new AdapterRegistry([claudeAdapter, piAdapter]),
      journal,
      now: () => 2_000,
      hookRefreshTimeoutMs: 40,
      hookWakeWaitTimeoutMs: 40,
    });

    await engine.start();

    expect(registeredReverseHandler).toBeDefined();
    const pullResult = (await registeredReverseHandler!(
      "srv_A",
      "mesh.pull",
      {
        fromServerId: "srv_A",
        slots: [
          { provider: "claude", slot: "default" },
          { provider: "pi", slot: "zai" },
        ],
      },
    )) as { envelopes: AuthRecordEnvelope[] };
    expect(pullResult.envelopes.map((e) => e.meta.provider)).toEqual(["claude"]);

    await expect(
      registeredReverseHandler!("srv_B", "mesh.pull", {
        fromServerId: "srv_A",
        slots: [{ provider: "claude", slot: "default" }],
      }),
    ).rejects.toThrow("Sender mismatch");

    await expect(
      engine.handleMeshPull({
        fromServerId: "srv_UNKNOWN",
        slots: [{ provider: "claude", slot: "default" }],
      }),
    ).rejects.toThrow("Unverified peer");

    const uiStatusText = JSON.stringify(engine.getUiStatus());
    expect(uiStatusText).not.toContain("sk-ant-secret-access-token");
    expect(uiStatusText).not.toContain("sk-ant-secret-refresh-token");
    expect(uiStatusText).not.toContain("sk-pi-secret-value");

    const startMs = Date.now();
    await engine.handleAgentOpenBefore("claude");
    expect(Date.now() - startMs).toBeLessThan(120);
    expect(invokeMock).toHaveBeenCalledWith(
      "srv_A",
      "mesh.refresh",
      expect.objectContaining({ provider: "claude", slot: "default" }),
    );

    await engine.stop();
  });

  it("keeps follower journal generation unchanged on writeSlot failure and pushes local peer state when excludeProviders changes", async () => {
    const dir = await mkdtemp(join(tmpdir(), "paseo-follower-write-"));
    tempDirs.push(dir);
    const journal = new AuthJournal(join(dir, "journal.json"));

    const claudeAdapter = new FakeAdapter("claude");
    const initialPayload = {
      claudeAiOauth: {
        accessToken: "tok-gen-1",
        refreshToken: "ref-gen-1",
        expiresAt: 50_000,
      },
    };
    claudeAdapter.records = [
      {
        meta: {
          provider: "claude",
          slot: "default",
          kind: "oauth",
          generation: 1,
          updatedAtMs: 1_000,
          expiresAtMs: 50_000,
          hasRefreshToken: true,
          originServerId: "srv_A",
          accountFingerprint: "fp-1",
          payloadHash: hashPayload(initialPayload),
          source: "import",
        },
        payload: initialPayload,
      },
    ];

    let writeFailure: Error | null = new Error("transient lock timeout");
    const originalWrite = claudeAdapter.writeSlot.bind(claudeAdapter);
    claudeAdapter.writeSlot = async (env) => {
      if (writeFailure) throw writeFailure;
      return originalWrite(env);
    };

    const notificationsSend = vi.fn(async () => ({ status: "sent" }));
    const updateLocalPeerState = vi.fn(async () => undefined);
    const peers: PeerDescriptor[] = [
      {
        serverId: "srv_A",
        label: "Leader A",
        online: true,
        hasPlugin: true,
        channelReady: true,
        linkDirection: "outbound",
        inHostDirectory: true,
        enabledProviders: ["claude"],
        excludedProviders: [],
        knownPeerIds: ["srv_B"],
      },
      {
        serverId: "srv_INBOUND",
        label: "Inbound Peer",
        online: true,
        hasPlugin: true,
        channelReady: true,
        linkDirection: "inbound",
        inHostDirectory: false,
        enabledProviders: ["claude"],
        excludedProviders: [],
        knownPeerIds: ["srv_B"],
      },
    ];

    const transport: MeshTransport = {
      selfServerId: "srv_B",
      selfLabel: "Follower B",
      start: async () => undefined,
      stop: async () => undefined,
      listPeers: () => peers,
      listLocalProviders: async (): Promise<ProviderSnapshotEntry[]> => [
        { id: "claude", enabled: true, status: "ready" },
      ],
      invoke: (async (_target: string, method: string) => {
        if (method === "mesh.digest") {
          return { serverId: "srv_A", records: [], requestedSlots: [] };
        }
        return { serverId: "srv_A", results: [] };
      }) as MeshTransport["invoke"],
      onPeersChanged: () => () => undefined,
      onProvidersChanged: () => () => undefined,
      updateLocalPeerState,
    };

    const engine = new AuthSyncPluginEngine({
      transport,
      adapters: new AdapterRegistry([claudeAdapter]),
      journal,
      notifications: { send: notificationsSend },
      now: () => 5_000,
    });

    await engine.start();
    expect(updateLocalPeerState).toHaveBeenCalledTimes(1);

    const gen2Payload = {
      claudeAiOauth: {
        accessToken: "tok-gen-2",
        refreshToken: "ref-gen-2",
        expiresAt: 90_000,
      },
    };
    const gen2Envelope: AuthRecordEnvelope = {
      meta: {
        provider: "claude",
        slot: "default",
        kind: "oauth",
        generation: 2,
        updatedAtMs: 5_000,
        expiresAtMs: 90_000,
        hasRefreshToken: true,
        originServerId: "srv_A",
        accountFingerprint: "fp-1",
        payloadHash: hashPayload(gen2Payload),
        source: "refresh",
      },
      payload: gen2Payload,
    };

    const transientPush = await engine.handleMeshPush({
      fromServerId: "srv_A",
      envelopes: [gen2Envelope],
    });
    expect(transientPush.results[0].decision).toBe("ignore");
    expect(journal.getMeta("claude", "default")?.generation).toBe(1);

    writeFailure = new KeychainOverflowError("claude", "overflow detected");
    const overflowPush = await engine.handleMeshPush({
      fromServerId: "srv_A",
      envelopes: [gen2Envelope],
    });
    expect(overflowPush.results[0].decision).toBe("ignore");
    expect(journal.getMeta("claude", "default")?.generation).toBe(1);
    expect(journal.getEntry("claude", "default")?.lastError).toContain("overflow detected");
    expect(notificationsSend).toHaveBeenCalledWith(
      expect.objectContaining({ key: "overflow:claude:default" }),
    );

    writeFailure = null;
    const retryPush = await engine.handleMeshPush({
      fromServerId: "srv_A",
      envelopes: [gen2Envelope],
    });
    expect(retryPush.results[0].decision).toBe("apply");
    expect(journal.getMeta("claude", "default")?.generation).toBe(2);

    updateLocalPeerState.mockClear();
    engine.updateSettings({
      ...DEFAULT_AUTH_SYNC_SETTINGS,
      excludeProviders: ["claude"],
    });
    expect(updateLocalPeerState).toHaveBeenCalledTimes(1);
    expect(updateLocalPeerState).toHaveBeenCalledWith({
      enabledProviders: ["claude"],
      excludedProviders: ["claude"],
    });

    engine.updateSettings({
      ...DEFAULT_AUTH_SYNC_SETTINGS,
      excludeProviders: ["claude"],
    });
    expect(updateLocalPeerState).toHaveBeenCalledTimes(1);

    await engine.stop();
  });

  it("does not send notifications for incomplete mesh peers", async () => {
    vi.useFakeTimers();
    const dir = await mkdtemp(join(tmpdir(), "paseo-incomplete-mesh-"));
    tempDirs.push(dir);
    const journal = new AuthJournal(join(dir, "journal.json"));

    let peerListener: (() => void) | undefined;
    const peers: PeerDescriptor[] = [
      {
        serverId: "srv_B",
        label: "Host B",
        online: true,
        hasPlugin: true,
        channelReady: true,
        linkDirection: "outbound",
        inHostDirectory: true,
        enabledProviders: ["claude"],
        excludedProviders: [],
        knownPeerIds: ["srv_A", "srv_C"],
      },
    ];
    const notificationsSend = vi.fn(async () => ({ status: "sent" }));

    const transport: MeshTransport = {
      selfServerId: "srv_A",
      selfLabel: "Host A",
      start: async () => undefined,
      stop: async () => undefined,
      listPeers: () => peers,
      listLocalProviders: async () => [
        { id: "claude", enabled: true, status: "ready" },
      ],
      invoke: (async () => ({ serverId: "srv_B", records: [], requestedSlots: [] })) as MeshTransport["invoke"],
      onPeersChanged: (listener) => {
        peerListener = listener;
        return () => {
          peerListener = undefined;
        };
      },
      onProvidersChanged: () => () => undefined,
    };

    const engine = new AuthSyncPluginEngine({
      transport,
      adapters: new AdapterRegistry([new FakeAdapter("claude")]),
      journal,
      notifications: { send: notificationsSend },
    });

    await engine.start();
    peerListener?.();

    await vi.advanceTimersByTimeAsync(60_000);
    expect(notificationsSend).not.toHaveBeenCalled();
    expect(engine.getUiStatus().incompleteMeshPeers).toEqual(["srv_C"]);

    await engine.stop();
  });
});

describe("3-node one-link-per-pair mesh integration (A->B, A->C, B->C)", () => {
  const tempDirs: string[] = [];

  afterEach(async () => {
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop()!;
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("converges election, reverse refresh, reverse push, and peer_state updates over one-way links", async () => {
    interface NodeRecord {
      serverId: string;
      label: string;
      adapter: FakeAdapter;
      journal: AuthJournal;
      transport: PaseoRelayTransport;
      engine: AuthSyncPluginEngine;
      outboundTargets: string[];
    }

    let nowMs = 10_000;
    const nodes = new Map<string, NodeRecord>();
    const dir = await mkdtemp(join(tmpdir(), "paseo-3node-"));
    tempDirs.push(dir);

    let channelOpenCount = 0;

    const createNode = (
      serverId: string,
      label: string,
      outboundTargets: string[],
    ): NodeRecord => {
      const adapter = new FakeAdapter("claude");
      const journal = new AuthJournal(join(dir, `${serverId}.json`));

      const localClient: LocalDaemonClient = {
        connect: async () => undefined,
        close: async () => undefined,
        getProvidersSnapshot: async () => ({
          entries: [{ provider: "claude", enabled: true, status: "ready" }],
        }),
        invokePluginRpc: async () => ({}),
        observePluginRpc: () => {
          throw new Error("Local observePluginRpc unused");
        },
        observeHosts: () => {
          const directory: HostDirectory = {
            self: { serverId, label },
            hosts: outboundTargets.map((targetId) => ({
              registrationId: `reg-${targetId}`,
              serverId: targetId,
              label: `Host ${targetId}`,
              source: { id: "manual", key: targetId },
              metadata: {},
              enabled: true,
              status: "online",
              targetDescription: `relay://${targetId}`,
              lastOnlineAt: null,
              nextRetryAt: null,
              error: null,
            })),
          };
          return {
            ready: Promise.resolve({ ...directory, subscriptionId: `hosts-${serverId}` }),
            subscribe: () => () => undefined,
            release: async () => undefined,
          };
        },
        openHostRoute: async (targetId) => `route-${serverId}-${targetId}`,
        closeHostRoute: () => undefined,
        observeEvents: () => ({
          subscribe: () => () => undefined,
          release: async () => undefined,
        }),
      };

      const transport = new PaseoRelayTransport({
        paseoHome: join(dir, `home-${serverId}`),
        bootstrapReader: async () => ({
          listen: "127.0.0.1:6767",
          localCredential: "cred",
        }),
        clientFactory: {
          createLocalClient: () => localClient,
          createRemoteClient: (_local, targetServerId): RoutedDaemonClient => {
            const channelControllers: AbortController[] = [];
            return {
              connect: async () => undefined,
              close: async () => {
                for (const ctrl of channelControllers) {
                  ctrl.abort();
                }
              },
              getProvidersSnapshot: async () => ({
                entries: [{ provider: "claude", enabled: true, status: "ready" }],
              }),
              invokePluginRpc: async (_pluginId, method, input) => {
                const target = nodes.get(targetServerId);
                if (!target) {
                  throw new Error(`Unknown target ${targetServerId}`);
                }
                if (method === "mesh.peer_state") {
                  return target.transport.handleMeshPeerState(
                    input as Parameters<PaseoRelayTransport["handleMeshPeerState"]>[0],
                  );
                }
                if (method === "mesh.reply") {
                  return target.transport.handleMeshReply(
                    input as Parameters<PaseoRelayTransport["handleMeshReply"]>[0],
                  );
                }
                if (method === "mesh.digest") {
                  return target.engine.handleMeshDigest(
                    input as Parameters<AuthSyncPluginEngine["handleMeshDigest"]>[0],
                  );
                }
                if (method === "mesh.pull") {
                  return target.engine.handleMeshPull(
                    input as Parameters<AuthSyncPluginEngine["handleMeshPull"]>[0],
                  );
                }
                if (method === "mesh.push") {
                  return target.engine.handleMeshPush(
                    input as Parameters<AuthSyncPluginEngine["handleMeshPush"]>[0],
                  );
                }
                if (method === "mesh.refresh") {
                  return target.engine.handleMeshRefresh(
                    input as Parameters<AuthSyncPluginEngine["handleMeshRefresh"]>[0],
                  );
                }
                throw new Error(`Unsupported RPC ${method}`);
              },
              observePluginRpc: (_pluginId, method, input): PluginRpcSubscription => {
                expect(method).toBe("mesh.channel");
                channelOpenCount += 1;
                const abortCtrl = new AbortController();
                channelControllers.push(abortCtrl);
                const subId = `sub-${serverId}-${targetServerId}-${channelOpenCount}`;
                let observerRef:
                  | {
                      snapshot(snapshot: { subscriptionId: string }): void;
                      update(message: { type: string; payload?: unknown }): void;
                      error?(error: unknown): void;
                    }
                  | undefined;

                const ready = new Promise<{ subscriptionId: string }>((resolve, reject) => {
                  queueMicrotask(() => {
                    const target = nodes.get(targetServerId);
                    if (!target) {
                      const err = new Error(`Target ${targetServerId} unavailable`);
                      observerRef?.error?.(err);
                      reject(err);
                      return;
                    }
                    try {
                      target.transport.handleMeshChannel(
                        input as Parameters<PaseoRelayTransport["handleMeshChannel"]>[0],
                        {
                          push: async (event) => {
                            if (abortCtrl.signal.aborted) return;
                            observerRef?.update({
                              type: "plugin.rpc.event",
                              payload: { subscriptionId: subId, event },
                            });
                          },
                          signal: abortCtrl.signal,
                        },
                      );
                      observerRef?.snapshot({ subscriptionId: subId });
                      resolve({ subscriptionId: subId });
                    } catch (err) {
                      observerRef?.error?.(err);
                      reject(err);
                    }
                  });
                });

                return {
                  ready,
                  subscribe(observer) {
                    observerRef = observer;
                    return () => {
                      observerRef = undefined;
                    };
                  },
                  release: async () => {
                    abortCtrl.abort();
                  },
                };
              },
            };
          },
        },
      });

      const engine = new AuthSyncPluginEngine({
        transport,
        adapters: new AdapterRegistry([adapter]),
        journal,
        now: () => nowMs,
        initialSettings: {
          ...DEFAULT_AUTH_SYNC_SETTINGS,
          leaderSettleSeconds: 0,
        },
      });

      const record: NodeRecord = {
        serverId,
        label,
        adapter,
        journal,
        transport,
        engine,
        outboundTargets,
      };
      nodes.set(serverId, record);
      return record;
    };

    const nodeA = createNode("srv_A", "Host A", ["srv_B", "srv_C"]);
    const nodeB = createNode("srv_B", "Host B", ["srv_C"]);
    const nodeC = createNode("srv_C", "Host C", []);

    const gen1Payload = {
      claudeAiOauth: {
        accessToken: "acc-gen-1",
        refreshToken: "ref-gen-1",
        expiresAt: nowMs + 60_000,
      },
    };
    nodeA.adapter.records = [
      {
        meta: {
          provider: "claude",
          slot: "default",
          kind: "oauth",
          generation: 1,
          updatedAtMs: nowMs,
          expiresAtMs: nowMs + 60_000,
          hasRefreshToken: true,
          originServerId: "srv_A",
          accountFingerprint: "fp-shared",
          payloadHash: hashPayload(gen1Payload),
          source: "login",
        },
        payload: gen1Payload,
      },
    ];

    nodeA.adapter.onRefresh = async (current) => {
      const nextPayload = {
        claudeAiOauth: {
          accessToken: "acc-gen-2",
          refreshToken: "ref-gen-2",
          expiresAt: nowMs + 3_600_000,
        },
      };
      return {
        meta: {
          ...current.meta,
          generation: current.meta.generation + 1,
          updatedAtMs: nowMs,
          expiresAtMs: nowMs + 3_600_000,
          originServerId: "srv_A",
          payloadHash: hashPayload(nextPayload),
          source: "refresh",
        },
        payload: nextPayload,
      };
    };

    try {
      await nodeC.engine.start();
      await nodeB.engine.start();
      await nodeA.engine.start();

      await waitForCondition(() => {
        const sA = nodeA.engine.getUiStatus();
        const sB = nodeB.engine.getUiStatus();
        const sC = nodeC.engine.getUiStatus();
        return (
          sA.peers.filter((p) => p.channelReady).length === 2 &&
          sB.peers.filter((p) => p.channelReady).length === 2 &&
          sC.peers.filter((p) => p.channelReady).length === 2 &&
          nodeB.journal.getMeta("claude", "default")?.generation === 1 &&
          nodeC.journal.getMeta("claude", "default")?.generation === 1
        );
      });

      const statusA = nodeA.engine.getUiStatus();
      const statusB = nodeB.engine.getUiStatus();
      const statusC = nodeC.engine.getUiStatus();

      expect(statusA.incompleteMeshPeers).toEqual([]);
      expect(statusB.incompleteMeshPeers).toEqual([]);
      expect(statusC.incompleteMeshPeers).toEqual([]);

      expect(statusA.peers.map((p) => [p.serverId, p.linkDirection])).toEqual([
        ["srv_B", "outbound"],
        ["srv_C", "outbound"],
      ]);
      expect(statusB.peers.map((p) => [p.serverId, p.linkDirection])).toEqual([
        ["srv_A", "inbound"],
        ["srv_C", "outbound"],
      ]);
      expect(statusC.peers.map((p) => [p.serverId, p.linkDirection])).toEqual([
        ["srv_A", "inbound"],
        ["srv_B", "inbound"],
      ]);

      expect(statusA.providers[0].leaderServerId).toBe("srv_A");
      expect(statusB.providers[0].leaderServerId).toBe("srv_A");
      expect(statusC.providers[0].leaderServerId).toBe("srv_A");

      const refreshResult = await nodeC.engine.handleUiRefreshNow({
        provider: "claude",
        slot: "default",
      });
      expect(refreshResult.ok).toBe(true);
      expect(refreshResult.status).toBe("refreshed");

      await waitForCondition(
        () =>
          nodeA.journal.getMeta("claude", "default")?.generation === 2 &&
          nodeB.journal.getMeta("claude", "default")?.generation === 2 &&
          nodeC.journal.getMeta("claude", "default")?.generation === 2,
      );

      const gen3Payload = {
        claudeAiOauth: {
          accessToken: "acc-gen-3-b",
          refreshToken: "ref-gen-3-b",
          expiresAt: nowMs + 7_200_000,
        },
      };
      await nodeB.adapter.writeSlot({
        meta: {
          provider: "claude",
          slot: "default",
          kind: "oauth",
          generation: 3,
          updatedAtMs: nowMs + 100,
          expiresAtMs: nowMs + 7_200_000,
          hasRefreshToken: true,
          originServerId: "srv_B",
          accountFingerprint: "fp-shared",
          payloadHash: hashPayload(gen3Payload),
          source: "login",
        },
        payload: gen3Payload,
      });

      const pushResult = await nodeB.engine.handleUiPushLocal({
        provider: "claude",
        slot: "default",
      });
      expect(pushResult.ok).toBe(true);
      expect(pushResult.pushedPeers).toBe(2);

      await waitForCondition(
        () =>
          nodeA.journal.getMeta("claude", "default")?.generation === 3 &&
          nodeB.journal.getMeta("claude", "default")?.generation === 3 &&
          nodeC.journal.getMeta("claude", "default")?.generation === 3,
      );

      const opensBeforeExclude = channelOpenCount;
      nodeA.engine.updateSettings({
        ...DEFAULT_AUTH_SYNC_SETTINGS,
        leaderSettleSeconds: 0,
        excludeProviders: ["claude"],
      });

      await waitForCondition(
        () =>
          nodeB.engine.getUiStatus().providers[0].leaderServerId === "srv_B" &&
          nodeC.engine.getUiStatus().providers[0].leaderServerId === "srv_B",
      );
      expect(channelOpenCount).toBe(opensBeforeExclude);
      expect(nodeB.engine.getUiStatus().providers[0].memberServerIds).toEqual([
        "srv_B",
        "srv_C",
      ]);
      expect(nodeC.engine.getUiStatus().providers[0].memberServerIds).toEqual([
        "srv_B",
        "srv_C",
      ]);
    } finally {
      await Promise.allSettled([
        nodeA.engine.stop(),
        nodeB.engine.stop(),
        nodeC.engine.stop(),
      ]);
    }
  });
});

describe("Multi-hop daisy-chain integration (A -> B <- C -> D)", () => {
  const tempDirs: string[] = [];

  afterEach(async () => {
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop()!;
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("syncs credentials, elects one leader, and forwards refresh/push across a 4-node daisy chain even when middle relay excludes the provider", async () => {
    interface ChainNode {
      serverId: string;
      label: string;
      adapter: FakeAdapter;
      journal: AuthJournal;
      transport: PaseoRelayTransport;
      engine: AuthSyncPluginEngine;
      outboundTargets: string[];
      setOnlineTargets: (targets: string[]) => void;
    }

    const nowMs = 1_700_100_000_000;
    const nodes = new Map<string, ChainNode>();

    const createChainNode = (
      serverId: string,
      label: string,
      initialOutboundTargets: string[],
      excludeProviders: string[] = [],
    ): ChainNode => {
      const dir = join(
        tmpdir(),
        `paseo-chain-${serverId}-${Math.random().toString(36).slice(2)}`,
      );
      tempDirs.push(dir);
      const journal = new AuthJournal(join(dir, "journal.json"));
      const adapter = new FakeAdapter("claude");
      let currentOutbound = [...initialOutboundTargets];
      let hostsObserver:
        | {
            snapshot(snapshot: HostDirectory): void;
            update(message: { type: string; payload?: unknown }): void;
          }
        | undefined;

      const buildHostDirectory = (): HostDirectory => ({
        self: { serverId, label },
        hosts: currentOutbound.map((targetId) => ({
          registrationId: `reg-${serverId}-${targetId}`,
          serverId: targetId,
          label: nodes.get(targetId)?.label ?? targetId,
          source: { id: "owner", key: "k" },
          metadata: {},
          enabled: true,
          status: "online",
          targetDescription: `mock://${targetId}`,
          lastOnlineAt: null,
          nextRetryAt: null,
          error: null,
        })),
      });

      const transport = new PaseoRelayTransport({
        bootstrapReader: async () => ({
          listen: `ws://127.0.0.1:0/${serverId}`,
          localCredential: "tok",
        }),
        getExcludedProviders: () => excludeProviders,
        clientFactory: {
          createLocalClient: () => ({
            connect: async () => undefined,
            close: async () => undefined,
            getProvidersSnapshot: async () => ({
              entries: [{ provider: "claude", enabled: true, status: "ready" }],
            }),
            invokePluginRpc: async () => undefined,
            observePluginRpc: () => ({
              ready: Promise.resolve({ subscriptionId: "local-unused" }),
              subscribe: () => () => undefined,
              release: async () => undefined,
            }),
            observeHosts: () => ({
              ready: Promise.resolve({
                ...buildHostDirectory(),
                subscriptionId: `hosts-sub-${serverId}`,
              }),
              subscribe(observer) {
                hostsObserver = observer;
                queueMicrotask(() => {
                  observer.snapshot(buildHostDirectory());
                });
                return () => {
                  hostsObserver = undefined;
                };
              },
              release: async () => undefined,
            }),
            openHostRoute: async (targetId) => `route-${serverId}-${targetId}`,
            closeHostRoute: () => undefined,
            observeEvents: () => ({
              subscribe: () => () => undefined,
              release: async () => undefined,
            }),
          }),
          createRemoteClient: (_local, targetServerId) => {
            const abortCtrls: AbortController[] = [];
            return {
              connect: async () => undefined,
              close: async () => {
                for (const ctrl of abortCtrls) {
                  ctrl.abort();
                }
              },
              getProvidersSnapshot: async () => ({ entries: [] }),
              invokePluginRpc: async (_pluginId, method, input) => {
                const target = nodes.get(targetServerId);
                if (!target) {
                  throw new Error(`Peer ${targetServerId} unavailable`);
                }
                if (method === "mesh.peer_state") {
                  return target.transport.handleMeshPeerState(
                    input as Parameters<PaseoRelayTransport["handleMeshPeerState"]>[0],
                  );
                }
                if (method === "mesh.reply") {
                  return target.transport.handleMeshReply(
                    input as Parameters<PaseoRelayTransport["handleMeshReply"]>[0],
                  );
                }
                if (method === "mesh.forward") {
                  return target.transport.handleMeshForward(
                    input as Parameters<PaseoRelayTransport["handleMeshForward"]>[0],
                  );
                }
                if (method === "mesh.digest") {
                  return target.engine.handleMeshDigest(
                    input as Parameters<AuthSyncPluginEngine["handleMeshDigest"]>[0],
                  );
                }
                if (method === "mesh.pull") {
                  return target.engine.handleMeshPull(
                    input as Parameters<AuthSyncPluginEngine["handleMeshPull"]>[0],
                  );
                }
                if (method === "mesh.push") {
                  return target.engine.handleMeshPush(
                    input as Parameters<AuthSyncPluginEngine["handleMeshPush"]>[0],
                  );
                }
                if (method === "mesh.refresh") {
                  return target.engine.handleMeshRefresh(
                    input as Parameters<AuthSyncPluginEngine["handleMeshRefresh"]>[0],
                  );
                }
                throw new Error(`Unexpected RPC ${method}`);
              },
              observePluginRpc: (_pluginId, method, input) => {
                expect(method).toBe("mesh.channel");
                const abortCtrl = new AbortController();
                abortCtrls.push(abortCtrl);
                const subId = `sub-${serverId}-${targetServerId}-${Math.random()}`;
                let observerRef:
                  | {
                      snapshot(snapshot: { subscriptionId: string }): void;
                      update(message: { type: string; payload?: unknown }): void;
                      error?(error: unknown): void;
                    }
                  | undefined;

                const ready = new Promise<{ subscriptionId: string }>((resolve, reject) => {
                  queueMicrotask(() => {
                    const target = nodes.get(targetServerId);
                    if (!target) {
                      const err = new Error(`Target ${targetServerId} unavailable`);
                      observerRef?.error?.(err);
                      reject(err);
                      return;
                    }
                    try {
                      target.transport.handleMeshChannel(
                        input as Parameters<PaseoRelayTransport["handleMeshChannel"]>[0],
                        {
                          push: async (event) => {
                            if (abortCtrl.signal.aborted) return;
                            observerRef?.update({
                              type: "plugin.rpc.event",
                              payload: { subscriptionId: subId, event },
                            });
                          },
                          signal: abortCtrl.signal,
                        },
                      );
                      observerRef?.snapshot({ subscriptionId: subId });
                      resolve({ subscriptionId: subId });
                    } catch (err) {
                      observerRef?.error?.(err);
                      reject(err);
                    }
                  });
                });

                return {
                  ready,
                  subscribe(observer) {
                    observerRef = observer;
                    return () => {
                      observerRef = undefined;
                    };
                  },
                  release: async () => {
                    abortCtrl.abort();
                  },
                };
              },
            };
          },
        },
      });

      const engine = new AuthSyncPluginEngine({
        transport,
        adapters: new AdapterRegistry([adapter]),
        journal,
        now: () => nowMs,
        initialSettings: {
          ...DEFAULT_AUTH_SYNC_SETTINGS,
          leaderSettleSeconds: 0,
          excludeProviders,
        },
      });

      const record: ChainNode = {
        serverId,
        label,
        adapter,
        journal,
        transport,
        engine,
        outboundTargets: currentOutbound,
        setOnlineTargets: (nextTargets: string[]) => {
          currentOutbound = [...nextTargets];
          hostsObserver?.update({
            type: "hosts.changed",
            payload: { directory: buildHostDirectory() },
          });
        },
      };
      nodes.set(serverId, record);
      return record;
    };

    const nodeA = createChainNode("srv_A", "Host A", ["srv_B"]);
    const nodeB = createChainNode("srv_B", "Host B", [], ["claude"]);
    const nodeC = createChainNode("srv_C", "Host C", ["srv_B", "srv_D"]);
    const nodeD = createChainNode("srv_D", "Host D", []);

    const gen1Payload = {
      claudeAiOauth: {
        accessToken: "chain-acc-1",
        refreshToken: "chain-ref-1",
        expiresAt: nowMs + 60_000,
      },
    };
    nodeA.adapter.records = [
      {
        meta: {
          provider: "claude",
          slot: "default",
          kind: "oauth",
          generation: 1,
          updatedAtMs: nowMs,
          expiresAtMs: nowMs + 60_000,
          hasRefreshToken: true,
          originServerId: "srv_A",
          accountFingerprint: "fp-chain",
          payloadHash: hashPayload(gen1Payload),
          source: "login",
        },
        payload: gen1Payload,
      },
    ];

    nodeA.adapter.onRefresh = async (current) => {
      const nextPayload = {
        claudeAiOauth: {
          accessToken: "chain-acc-2",
          refreshToken: "chain-ref-2",
          expiresAt: nowMs + 3_600_000,
        },
      };
      return {
        meta: {
          ...current.meta,
          generation: current.meta.generation + 1,
          updatedAtMs: nowMs + 10,
          expiresAtMs: nowMs + 3_600_000,
          originServerId: "srv_A",
          payloadHash: hashPayload(nextPayload),
          source: "refresh",
        },
        payload: nextPayload,
      };
    };

    try {
      await nodeD.engine.start();
      await nodeB.engine.start();
      await nodeC.engine.start();
      await nodeA.engine.start();

      await waitForCondition(() => {
        const sA = nodeA.engine.getUiStatus();
        const sD = nodeD.engine.getUiStatus();
        return (
          sA.peers.filter((p) => p.channelReady).length === 3 &&
          sD.peers.filter((p) => p.channelReady).length === 3 &&
          nodeC.journal.getMeta("claude", "default")?.generation === 1 &&
          nodeD.journal.getMeta("claude", "default")?.generation === 1
        );
      });

      const sA = nodeA.engine.getUiStatus();
      const sB = nodeB.engine.getUiStatus();
      const sC = nodeC.engine.getUiStatus();
      const sD = nodeD.engine.getUiStatus();

      expect(sA.incompleteMeshPeers).toEqual([]);
      expect(sB.incompleteMeshPeers).toEqual([]);
      expect(sC.incompleteMeshPeers).toEqual([]);
      expect(sD.incompleteMeshPeers).toEqual([]);

      const peerCFromA = sA.peers.find((p) => p.serverId === "srv_C");
      const peerDFromA = sA.peers.find((p) => p.serverId === "srv_D");
      expect(peerCFromA?.linkDirection).toBe("relayed");
      expect(peerCFromA?.hops).toBe(2);
      expect(peerCFromA?.viaServerIds).toEqual(["srv_B"]);
      expect(peerDFromA?.linkDirection).toBe("relayed");
      expect(peerDFromA?.hops).toBe(3);
      expect(peerDFromA?.viaServerIds).toEqual(["srv_B", "srv_C"]);

      expect(sA.providers[0].leaderServerId).toBe("srv_A");
      expect(sC.providers[0].leaderServerId).toBe("srv_A");
      expect(sD.providers[0].leaderServerId).toBe("srv_A");
      expect(sD.providers[0].memberServerIds).toEqual(["srv_A", "srv_C", "srv_D"]);
      expect(nodeB.journal.getMeta("claude", "default")).toBeUndefined();

      const refreshRes = await nodeD.engine.handleUiRefreshNow({
        provider: "claude",
        slot: "default",
      });
      expect(refreshRes.ok).toBe(true);
      expect(refreshRes.status).toBe("refreshed");

      await waitForCondition(
        () =>
          nodeA.journal.getMeta("claude", "default")?.generation === 2 &&
          nodeC.journal.getMeta("claude", "default")?.generation === 2 &&
          nodeD.journal.getMeta("claude", "default")?.generation === 2,
      );
      expect(nodeB.journal.getMeta("claude", "default")).toBeUndefined();

      const gen3Payload = {
        claudeAiOauth: {
          accessToken: "chain-acc-3-from-d",
          refreshToken: "chain-ref-3-from-d",
          expiresAt: nowMs + 7_200_000,
        },
      };
      await nodeD.adapter.writeSlot({
        meta: {
          provider: "claude",
          slot: "default",
          kind: "oauth",
          generation: 3,
          updatedAtMs: nowMs + 100,
          expiresAtMs: nowMs + 7_200_000,
          hasRefreshToken: true,
          originServerId: "srv_D",
          accountFingerprint: "fp-chain",
          payloadHash: hashPayload(gen3Payload),
          source: "login",
        },
        payload: gen3Payload,
      });

      const pushRes = await nodeD.engine.handleUiPushLocal({
        provider: "claude",
        slot: "default",
      });
      expect(pushRes.ok).toBe(true);
      expect(pushRes.pushedPeers).toBe(2);

      await waitForCondition(
        () =>
          nodeA.journal.getMeta("claude", "default")?.generation === 3 &&
          nodeC.journal.getMeta("claude", "default")?.generation === 3,
      );

      await expect(
        nodeB.transport.handleMeshForward({
          originServerId: "srv_A",
          targetServerId: "srv_D",
          method: "mesh.digest",
          input: { fromServerId: "srv_A", records: [] },
          ttl: 0,
          visited: ["srv_A"],
        }),
      ).rejects.toThrow(/TTL exceeded/);

      await expect(
        nodeB.transport.handleMeshForward({
          originServerId: "srv_A",
          targetServerId: "srv_D",
          method: "mesh.digest",
          input: { fromServerId: "srv_A", records: [] },
          ttl: 4,
          visited: ["srv_A", "srv_B"],
        }),
      ).rejects.toThrow(/Routing loop/);

      await expect(
        nodeD.transport.handleMeshForward({
          originServerId: "srv_A",
          targetServerId: "srv_D",
          method: "mesh.digest",
          input: { fromServerId: "srv_SPOOF", records: [] },
          ttl: 4,
          visited: ["srv_A", "srv_B", "srv_C"],
        }),
      ).rejects.toThrow(/Sender mismatch/);

      nodeC.setOnlineTargets(["srv_D"]);
      await waitForCondition(
        () =>
          nodeA.engine.getUiStatus().peers.filter((p) => p.channelReady).length === 1 &&
          nodeC.engine.getUiStatus().providers[0].leaderServerId === "srv_C" &&
          nodeD.engine.getUiStatus().providers[0].leaderServerId === "srv_C",
      );
      expect(nodeA.engine.getUiStatus().peers.map((p) => p.serverId)).toEqual(["srv_B"]);
    } finally {
      await Promise.allSettled([
        nodeA.engine.stop(),
        nodeB.engine.stop(),
        nodeC.engine.stop(),
        nodeD.engine.stop(),
      ]);
    }
  });
});
