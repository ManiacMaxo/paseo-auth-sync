import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { InvalidGrantError } from "../server/adapters/interface";
import {
  RefreshScheduler,
  TRANSIENT_BACKOFF_MS,
  computeRefreshLeadMs,
} from "../server/scheduler";
import { WakeMonitor } from "../server/wake-monitor";
import { DEFAULT_AUTH_SYNC_SETTINGS } from "../shared/settings";
import type { AuthRecordEnvelope } from "../shared/types";

function makeEnvelope(overrides?: {
  generation?: number;
  updatedAtMs?: number;
  expiresAtMs?: number;
  payloadHash?: string;
}): AuthRecordEnvelope {
  return {
    meta: {
      provider: "claude",
      slot: "default",
      kind: "oauth",
      generation: overrides?.generation ?? 1,
      updatedAtMs: overrides?.updatedAtMs ?? 1_000,
      expiresAtMs: overrides?.expiresAtMs ?? 1_000 + 3_600_000,
      hasRefreshToken: true,
      originServerId: "srv_A",
      accountFingerprint: "fp",
      payloadHash: overrides?.payloadHash ?? "hash_v1",
      source: "import",
    },
    payload: { accessToken: "fake-token" },
  };
}

describe("scheduler and wake monitor", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("clamps refresh lead time accurately for short, medium, and long TTLs", () => {
    const settings = DEFAULT_AUTH_SYNC_SETTINGS;
    expect(computeRefreshLeadMs(10 * 60_000, settings)).toBe(5 * 60_000);
    expect(computeRefreshLeadMs(100 * 60_000, settings)).toBe(40 * 60_000);
    expect(computeRefreshLeadMs(1000 * 60_000, settings)).toBe(120 * 60_000);
  });

  it("detects sleep/wake wall-clock drift exceeding 30 seconds", () => {
    let wall = 100_000;
    let mono = 10_000;
    const wakes: number[] = [];

    const monitor = new WakeMonitor({
      intervalMs: 5_000,
      jumpThresholdMs: 30_000,
      nowWall: () => wall,
      nowMono: () => mono,
      onWake: (jump) => wakes.push(jump),
    });

    monitor.start();
    wall += 5_000;
    mono += 5_000;
    monitor.tick();
    expect(wakes).toHaveLength(0);

    wall += 60_000;
    mono += 5_000;
    monitor.tick();
    expect(wakes).toHaveLength(1);
    expect(wakes[0]).toBeGreaterThanOrEqual(55_000);

    monitor.stop();
  });

  it("enforces single-flight refresh lock across concurrent callers", async () => {
    let nowMs = 5_000_000;
    let current = makeEnvelope({
      updatedAtMs: nowMs - 3_500_000,
      expiresAtMs: nowMs + 100_000,
    });
    let resolveRefresh!: (env: AuthRecordEnvelope) => void;
    const executeRefresh = vi.fn(
      () =>
        new Promise<AuthRecordEnvelope>((resolve) => {
          resolveRefresh = resolve;
        }),
    );
    const persistAndBroadcast = vi.fn(async (env: AuthRecordEnvelope) => {
      current = env;
    });

    const scheduler = new RefreshScheduler({
      now: () => nowMs,
      getSettings: () => DEFAULT_AUTH_SYNC_SETTINGS,
      isSelfLeader: () => true,
      getLeaderServerId: () => "srv_A",
      getAllSlots: () => [{ envelope: current }],
      getSlot: () => ({ envelope: current }),
      executeRefresh,
      persistAndBroadcast,
      recheckPeersAfterInvalidGrant: async () => null,
      onReauthRequired: async () => undefined,
    });

    const p1 = scheduler.refreshSlot("claude", "default", { force: true });
    const p2 = scheduler.refreshSlot("claude", "default", { force: true });
    const p3 = scheduler.refreshSlot("claude", "default", { force: true });

    expect(executeRefresh).toHaveBeenCalledTimes(1);

    const nextEnv = makeEnvelope({
      generation: 2,
      updatedAtMs: nowMs,
      expiresAtMs: nowMs + 7_200_000,
      payloadHash: "hash_v2",
    });
    resolveRefresh(nextEnv);

    const [r1, r2, r3] = await Promise.all([p1, p2, p3]);
    expect(r1.status).toBe("refreshed");
    expect(r2.status).toBe("refreshed");
    expect(r3.status).toBe("refreshed");
    expect(persistAndBroadcast).toHaveBeenCalledTimes(1);
    scheduler.stop();
  });

  it("pauses scheduled refreshes during wake barrier and resumes after digest round", async () => {
    const nowMs = 5_000_000;
    let slot = makeEnvelope({
      updatedAtMs: nowMs - 3_600_000,
      expiresAtMs: nowMs - 1_000,
    });
    const executeRefresh = vi.fn(async () =>
      makeEnvelope({
        generation: 2,
        updatedAtMs: nowMs,
        expiresAtMs: nowMs + 7_200_000,
        payloadHash: "hash_v2",
      }),
    );

    let finishSync!: (res: { onlinePeers: number }) => void;
    const scheduler = new RefreshScheduler({
      now: () => nowMs,
      getSettings: () => ({
        ...DEFAULT_AUTH_SYNC_SETTINGS,
        leaderSettleSeconds: 0,
      }),
      isSelfLeader: () => true,
      getLeaderServerId: () => "srv_A",
      getAllSlots: () => [{ envelope: slot }],
      getSlot: () => ({ envelope: slot }),
      executeRefresh,
      persistAndBroadcast: async (env) => {
        slot = env;
      },
      recheckPeersAfterInvalidGrant: async () => null,
      onReauthRequired: async () => undefined,
    });

    const barrierPromise = scheduler.runWakeBarrier(
      () =>
        new Promise((resolve) => {
          finishSync = resolve;
        }),
    );

    expect(scheduler.isWaking).toBe(true);
    await vi.advanceTimersByTimeAsync(1_000);
    expect(executeRefresh).toHaveBeenCalledTimes(0);

    finishSync({ onlinePeers: 2 });
    await barrierPromise;
    expect(scheduler.isWaking).toBe(false);

    await vi.advanceTimersByTimeAsync(10);
    expect(executeRefresh).toHaveBeenCalledTimes(1);
    scheduler.stop();
  });

  it("recovers from invalid_grant when a peer holds a newer revision, else marks reauth_required", async () => {
    const nowMs = 5_000_000;
    let current = makeEnvelope({
      generation: 1,
      updatedAtMs: nowMs - 3_500_000,
      expiresAtMs: nowMs + 100_000,
    });

    const onReauthRequired = vi.fn(async () => undefined);
    const peerRecovered = makeEnvelope({
      generation: 2,
      updatedAtMs: nowMs,
      expiresAtMs: nowMs + 7_200_000,
      payloadHash: "hash_peer_v2",
    });

    const recoveringScheduler = new RefreshScheduler({
      now: () => nowMs,
      getSettings: () => DEFAULT_AUTH_SYNC_SETTINGS,
      isSelfLeader: () => true,
      getLeaderServerId: () => "srv_A",
      getAllSlots: () => [{ envelope: current }],
      getSlot: () => ({ envelope: current }),
      executeRefresh: async () => {
        throw new InvalidGrantError("claude", "default", "invalid_grant");
      },
      persistAndBroadcast: async () => undefined,
      recheckPeersAfterInvalidGrant: async () => {
        current = peerRecovered;
        return peerRecovered;
      },
      onReauthRequired,
    });

    const recoveredResult = await recoveringScheduler.refreshSlot("claude", "default", {
      force: true,
    });
    expect(recoveredResult.status).toBe("recovered");
    expect(onReauthRequired).not.toHaveBeenCalled();
    recoveringScheduler.stop();

    const failingScheduler = new RefreshScheduler({
      now: () => nowMs,
      getSettings: () => DEFAULT_AUTH_SYNC_SETTINGS,
      isSelfLeader: () => true,
      getLeaderServerId: () => "srv_A",
      getAllSlots: () => [{ envelope: current }],
      getSlot: () => ({ envelope: current }),
      executeRefresh: async () => {
        throw new InvalidGrantError("claude", "default", "invalid_grant");
      },
      persistAndBroadcast: async () => undefined,
      recheckPeersAfterInvalidGrant: async () => null,
      onReauthRequired,
    });

    const failedResult = await failingScheduler.refreshSlot("claude", "default", {
      force: true,
    });
    expect(failedResult.status).toBe("reauth_required");
    expect(onReauthRequired).toHaveBeenCalledTimes(1);
    failingScheduler.stop();
  });

  it("backs off exponentially on transient errors", async () => {
    const nowMs = 5_000_000;
    const current = makeEnvelope({
      updatedAtMs: nowMs - 3_500_000,
      expiresAtMs: nowMs - 1_000,
    });
    const delays: number[] = [];

    const scheduler = new RefreshScheduler({
      now: () => nowMs,
      getSettings: () => DEFAULT_AUTH_SYNC_SETTINGS,
      isSelfLeader: () => true,
      getLeaderServerId: () => "srv_A",
      getAllSlots: () => [{ envelope: current }],
      getSlot: () => ({ envelope: current }),
      executeRefresh: async () => {
        throw new Error("HTTP 503 Service Unavailable");
      },
      persistAndBroadcast: async () => undefined,
      recheckPeersAfterInvalidGrant: async () => null,
      onReauthRequired: async () => undefined,
      onTransientError: async (_p, _s, _m, retryInMs) => {
        delays.push(retryInMs);
      },
    });

    for (let i = 0; i < TRANSIENT_BACKOFF_MS.length; i += 1) {
      await scheduler.refreshSlot("claude", "default", { force: true });
    }

    expect(delays).toEqual(TRANSIENT_BACKOFF_MS);
    scheduler.stop();
  });
});
