import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { HostDirectory } from "@getpaseo/client";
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
  type RoutedDaemonClient,
  createDefaultClientFactory,
  readLocalPaseoBootstrap,
} from "../server/transport/paseo-relay";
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

  async refreshSlot(): Promise<AuthRecordEnvelope | null> {
    return this.refreshed ? structuredClone(this.refreshed) : null;
  }

  watch(): () => void {
    return () => undefined;
  }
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

  it("pools routed clients, observes provider events, excludes inbound-only peers from knownPeerIds, and marks no_plugin", async () => {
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
    const sentHellos: Array<{ serverId: string; payload: { knownPeerIds: string[]; excludedProviders: string[] } }> = [];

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
          getProvidersSnapshot: async () => ({
            entries:
              serverId === "srv_B"
                ? [
                    { provider: "claude", enabled: true, status: "ready" },
                    { provider: "pi", enabled: true, status: "unavailable" },
                  ]
                : [{ provider: "claude", enabled: true, status: "ready" }],
          }),
          invokePluginRpc: async (_pluginId, method, input) => {
            if (serverId === "srv_C") {
              throw new Error("Plugin is not available");
            }
            if (method === "mesh.hello") {
              sentHellos.push({
                serverId,
                payload: input as { knownPeerIds: string[]; excludedProviders: string[] },
              });
              return {
                serverId: "srv_B",
                label: "Host B",
                pluginVersion: "0.1.0",
                os: "linux",
                excludedProviders: [],
                knownPeerIds: ["srv_A"],
              };
            }
            return { ok: true };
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

    const peersBeforeInbound = transport.listPeers();
    const peerB = peersBeforeInbound.find((p) => p.serverId === "srv_B");
    const peerC = peersBeforeInbound.find((p) => p.serverId === "srv_C");
    expect(peerB?.enabledProviders).toEqual(["claude"]);
    expect(peerB?.hasPlugin).toBe(true);
    expect(peerB?.mutualHello).toBe(false);
    expect(peerC?.hasPlugin).toBe(false);

    transport.recordInboundHello({
      serverId: "srv_B",
      label: "Host B",
      excludedProviders: [],
      knownPeerIds: ["srv_A"],
    });
    expect(
      transport.listPeers().find((p) => p.serverId === "srv_B")?.mutualHello,
    ).toBe(true);

    transport.recordInboundHello({
      serverId: "srv_UNCONFIGURED",
      label: "Ghost Peer",
      excludedProviders: [],
      knownPeerIds: ["srv_A"],
    });
    const ghost = transport
      .listPeers()
      .find((p) => p.serverId === "srv_UNCONFIGURED");
    expect(ghost?.inHostDirectory).toBe(false);

    sentHellos.length = 0;
    await transport.broadcastHello();
    expect(sentHellos).toHaveLength(1);
    expect(sentHellos[0].payload.knownPeerIds).not.toContain("srv_UNCONFIGURED");
    expect(sentHellos[0].payload.knownPeerIds).toContain("srv_B");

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
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(closedRemoteClients).toContain("srv_B");
    expect(closedRoutes).toContain("route-srv_B");

    await transport.stop();
    expect(eventsRelease).toHaveBeenCalledTimes(1);
  });
});

describe("AuthSyncPluginEngine security and hook fail-open", () => {
  const tempDirs: string[] = [];

  afterEach(async () => {
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop()!;
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("enforces provider boundaries on mesh.pull, redacts UI status, and fails open on agent.open.before", async () => {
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
        mutualHello: true,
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

    const pullResult = await engine.handleMeshPull({
      fromServerId: "srv_A",
      slots: [
        { provider: "claude", slot: "default" },
        { provider: "pi", slot: "zai" },
      ],
    });
    expect(pullResult.envelopes.map((e) => e.meta.provider)).toEqual(["claude"]);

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

  it("keeps follower journal generation unchanged on writeSlot failure and broadcasts hello when excludeProviders changes", async () => {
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
    const broadcastHello = vi.fn(async () => undefined);
    const peers: PeerDescriptor[] = [
      {
        serverId: "srv_A",
        label: "Leader A",
        online: true,
        hasPlugin: true,
        mutualHello: true,
        inHostDirectory: true,
        enabledProviders: ["claude"],
        excludedProviders: [],
        knownPeerIds: ["srv_B"],
      },
      {
        serverId: "srv_UNCONFIGURED",
        label: "Inbound Only",
        online: false,
        hasPlugin: true,
        mutualHello: false,
        inHostDirectory: false,
        enabledProviders: [],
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
      broadcastHello,
    };

    const engine = new AuthSyncPluginEngine({
      transport,
      adapters: new AdapterRegistry([claudeAdapter]),
      journal,
      notifications: { send: notificationsSend },
      now: () => 5_000,
    });

    await engine.start();

    const helloReply = await engine.handleMeshHello({
      serverId: "srv_A",
      label: "Leader A",
      pluginVersion: "0.1.0",
      os: "linux",
      excludedProviders: [],
      knownPeerIds: ["srv_B"],
    });
    expect(helloReply.knownPeerIds).toEqual(["srv_A"]);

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

    engine.updateSettings({
      ...DEFAULT_AUTH_SYNC_SETTINGS,
      excludeProviders: ["claude"],
    });
    expect(broadcastHello).toHaveBeenCalledTimes(1);

    engine.updateSettings({
      ...DEFAULT_AUTH_SYNC_SETTINGS,
      excludeProviders: ["claude"],
    });
    expect(broadcastHello).toHaveBeenCalledTimes(1);

    await engine.stop();
  });
});
