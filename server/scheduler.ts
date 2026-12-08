import type { AuthSyncSettings } from "../shared/settings";
import { type AuthRecordEnvelope, slotKey } from "../shared/types";
import { isInvalidGrantError, redactError } from "./redact";

export const TRANSIENT_BACKOFF_MS: readonly number[] = [
  30_000,
  60_000,
  120_000,
  300_000,
  900_000,
];

export function computeRefreshLeadMs(
  ttlMs: number,
  settings: Pick<
    AuthSyncSettings,
    "refreshLeadFraction" | "refreshLeadMinMinutes" | "refreshLeadMaxMinutes"
  >,
): number {
  const safeTtlMs = Math.max(0, ttlMs);
  const minMs = Math.min(settings.refreshLeadMinMinutes * 60_000, safeTtlMs * 0.5);
  const maxMs = Math.max(minMs, settings.refreshLeadMaxMinutes * 60_000);
  const targetMs = safeTtlMs * settings.refreshLeadFraction;
  return Math.min(Math.max(targetMs, minMs), maxMs);
}

export function computeRefreshTargetMs(
  envelope: AuthRecordEnvelope,
  settings: Pick<
    AuthSyncSettings,
    "refreshLeadFraction" | "refreshLeadMinMinutes" | "refreshLeadMaxMinutes"
  >,
  nowMs: number,
): number | null {
  const { meta } = envelope;
  if (meta.kind !== "oauth" || !meta.hasRefreshToken || meta.expiresAtMs === undefined) {
    return null;
  }
  const inferredTtl = meta.expiresAtMs - meta.updatedAtMs;
  const ttlMs = inferredTtl > 0 ? inferredTtl : Math.max(0, meta.expiresAtMs - nowMs);
  const leadMs = computeRefreshLeadMs(ttlMs, settings);
  return meta.expiresAtMs - leadMs;
}

export interface RefreshOutcome {
  status:
    | "refreshed"
    | "fresh"
    | "recovered"
    | "reauth_required"
    | "unsupported"
    | "not_leader"
    | "error";
  envelope?: AuthRecordEnvelope;
  error?: string;
}

export interface RefreshSchedulerDeps {
  now?: () => number;
  getSettings: () => AuthSyncSettings;
  isSelfLeader: (provider: string) => boolean;
  getLeaderServerId: (provider: string) => string | null;
  getAllSlots: () => Array<{
    envelope: AuthRecordEnvelope;
    reauthRequired?: boolean;
  }>;
  getSlot: (
    provider: string,
    slot: string,
  ) => { envelope: AuthRecordEnvelope; reauthRequired?: boolean } | undefined;
  executeRefresh: (
    envelope: AuthRecordEnvelope,
  ) => Promise<AuthRecordEnvelope | null>;
  persistAndBroadcast: (envelope: AuthRecordEnvelope) => Promise<void>;
  recheckPeersAfterInvalidGrant: (
    provider: string,
    slot: string,
  ) => Promise<AuthRecordEnvelope | null>;
  onReauthRequired: (
    provider: string,
    slot: string,
    message: string,
  ) => Promise<void>;
  onTransientError?: (
    provider: string,
    slot: string,
    message: string,
    retryInMs: number,
  ) => Promise<void>;
  onStateChanged?: () => void;
}

export class RefreshScheduler {
  private readonly deps: RefreshSchedulerDeps;
  private readonly now: () => number;
  private readonly timers = new Map<string, ReturnType<typeof setTimeout>>();
  private readonly inFlight = new Map<string, Promise<RefreshOutcome>>();
  private readonly transientAttempts = new Map<string, number>();
  private readonly lastLeaderByProvider = new Map<string, string | null>();
  private readonly leaderSettledAtByProvider = new Map<string, number>();
  private waking = true;
  private zeroPeersAfterBarrier = false;
  private barrierDonePromise: Promise<void> = Promise.resolve();
  private resolveBarrierDone: (() => void) | null = null;
  private stopped = false;

  constructor(deps: RefreshSchedulerDeps) {
    this.deps = deps;
    this.now = deps.now ?? (() => Date.now());
  }

  get isWaking(): boolean {
    return this.waking;
  }

  get isZeroPeersMode(): boolean {
    return this.zeroPeersAfterBarrier;
  }

  pauseForWake(): void {
    this.waking = true;
    this.clearAllTimers();
    if (!this.resolveBarrierDone) {
      this.barrierDonePromise = new Promise<void>((resolve) => {
        this.resolveBarrierDone = resolve;
      });
    }
    this.deps.onStateChanged?.();
  }

  async runWakeBarrier(
    syncRound: () => Promise<{ onlinePeers: number }>,
  ): Promise<{ timedOut: boolean; onlinePeers: number }> {
    this.pauseForWake();
    const timeoutMs = this.deps.getSettings().startupSyncTimeoutSeconds * 1_000;
    let timedOut = false;
    let onlinePeers = 0;
    let timeoutHandle: ReturnType<typeof setTimeout> | null = null;

    try {
      const outcome = await Promise.race([
        syncRound().then((result) => ({ kind: "done" as const, result })),
        new Promise<{ kind: "timeout" }>((resolve) => {
          timeoutHandle = setTimeout(() => resolve({ kind: "timeout" }), timeoutMs);
        }),
      ]);
      if (outcome.kind === "timeout") {
        timedOut = true;
        onlinePeers = 0;
      } else {
        onlinePeers = outcome.result.onlinePeers;
      }
    } finally {
      if (timeoutHandle !== null) {
        clearTimeout(timeoutHandle);
      }
      this.zeroPeersAfterBarrier = onlinePeers === 0;
      this.waking = false;
      const done = this.resolveBarrierDone;
      this.resolveBarrierDone = null;
      done?.();
      this.deps.onStateChanged?.();
      if (!this.stopped) {
        this.rescheduleAll();
      }
    }

    return { timedOut, onlinePeers };
  }

  async waitForWakeBarrier(timeoutMs: number): Promise<void> {
    if (!this.waking) return;
    let timer: ReturnType<typeof setTimeout> | null = null;
    try {
      await Promise.race([
        this.barrierDonePromise,
        new Promise<void>((resolve) => {
          timer = setTimeout(resolve, timeoutMs);
        }),
      ]);
    } finally {
      if (timer !== null) clearTimeout(timer);
    }
  }

  noteLeadershipSnapshot(providers: readonly string[]): void {
    const settleMs = this.deps.getSettings().leaderSettleSeconds * 1_000;
    const nowMs = this.now();
    for (const provider of providers) {
      const leader = this.deps.getLeaderServerId(provider);
      const previous = this.lastLeaderByProvider.get(provider);
      if (previous !== undefined && previous !== leader) {
        this.leaderSettledAtByProvider.set(provider, nowMs + settleMs);
      }
      this.lastLeaderByProvider.set(provider, leader);
    }
  }

  isSlotDueOrNearExpiry(envelope: AuthRecordEnvelope): boolean {
    const targetMs = computeRefreshTargetMs(
      envelope,
      this.deps.getSettings(),
      this.now(),
    );
    if (targetMs === null) return false;
    return this.now() >= targetMs;
  }

  clearSlotBackoff(provider: string, slot: string): void {
    this.transientAttempts.delete(slotKey(provider, slot));
  }

  rescheduleAll(): void {
    this.clearAllTimers();
    if (this.stopped || this.waking) return;
    const settings = this.deps.getSettings();
    if (!settings.enabled) return;

    const nowMs = this.now();
    for (const entry of this.deps.getAllSlots()) {
      const { envelope, reauthRequired } = entry;
      const { provider, slot } = envelope.meta;
      if (reauthRequired) continue;
      if (!this.deps.isSelfLeader(provider)) continue;

      const targetMs = computeRefreshTargetMs(envelope, settings, nowMs);
      if (targetMs === null) continue;

      if (this.zeroPeersAfterBarrier && targetMs > nowMs) {
        const delayMs = Math.max(0, targetMs - nowMs);
        this.scheduleSlotTimer(provider, slot, delayMs);
        continue;
      }

      const settleAtMs = this.leaderSettledAtByProvider.get(provider) ?? 0;
      const effectiveTargetMs = Math.max(targetMs, settleAtMs);
      const delayMs = Math.max(0, effectiveTargetMs - nowMs);
      this.scheduleSlotTimer(provider, slot, delayMs);
    }
  }

  private scheduleSlotTimer(
    provider: string,
    slot: string,
    delayMs: number,
  ): void {
    const key = slotKey(provider, slot);
    const existing = this.timers.get(key);
    if (existing !== undefined) {
      clearTimeout(existing);
    }
    const clampedDelay = Math.min(delayMs, 2_147_483_647);
    const handle = setTimeout(() => {
      this.timers.delete(key);
      void this.refreshSlot(provider, slot, { scheduled: true });
    }, clampedDelay);
    if (typeof handle === "object" && "unref" in handle) {
      handle.unref();
    }
    this.timers.set(key, handle);
  }

  async refreshSlot(
    provider: string,
    slot: string,
    options?: {
      minExpiresAtMs?: number;
      force?: boolean;
      scheduled?: boolean;
    },
  ): Promise<RefreshOutcome> {
    const key = slotKey(provider, slot);
    const existing = this.inFlight.get(key);
    if (existing) {
      return existing;
    }

    const work = this.runSingleFlightRefresh(provider, slot, options).finally(
      () => {
        if (this.inFlight.get(key) === work) {
          this.inFlight.delete(key);
        }
      },
    );
    this.inFlight.set(key, work);
    return work;
  }

  private async runSingleFlightRefresh(
    provider: string,
    slot: string,
    options?: {
      minExpiresAtMs?: number;
      force?: boolean;
      scheduled?: boolean;
    },
  ): Promise<RefreshOutcome> {
    if (!this.deps.isSelfLeader(provider)) {
      return { status: "not_leader" };
    }

    const current = this.deps.getSlot(provider, slot);
    if (!current) {
      return { status: "unsupported", error: "Slot not found locally" };
    }
    if (current.reauthRequired && !options?.force) {
      return { status: "reauth_required", error: "Slot requires re-authentication" };
    }

    const { envelope } = current;
    if (envelope.meta.kind !== "oauth" || !envelope.meta.hasRefreshToken) {
      return { status: "unsupported", error: "Slot does not support OAuth refresh" };
    }

    if (
      !options?.force &&
      options?.minExpiresAtMs !== undefined &&
      envelope.meta.expiresAtMs !== undefined &&
      envelope.meta.expiresAtMs >= options.minExpiresAtMs
    ) {
      return { status: "fresh", envelope };
    }

    if (
      options?.scheduled &&
      !this.isSlotDueOrNearExpiry(envelope)
    ) {
      this.rescheduleAll();
      return { status: "fresh", envelope };
    }

    try {
      const refreshed = await this.deps.executeRefresh(envelope);
      if (!refreshed) {
        return { status: "unsupported", error: "Provider adapter cannot refresh slot" };
      }

      this.transientAttempts.delete(slotKey(provider, slot));
      await this.deps.persistAndBroadcast(refreshed);
      this.rescheduleAll();
      return { status: "refreshed", envelope: refreshed };
    } catch (error) {
      if (isInvalidGrantError(error)) {
        const recovered = await this.deps.recheckPeersAfterInvalidGrant(
          provider,
          slot,
        );
        if (recovered) {
          this.transientAttempts.delete(slotKey(provider, slot));
          this.rescheduleAll();
          return { status: "recovered", envelope: recovered };
        }

        const message = redactError(error);
        this.transientAttempts.delete(slotKey(provider, slot));
        await this.deps.onReauthRequired(provider, slot, message);
        return { status: "reauth_required", error: message };
      }

      const key = slotKey(provider, slot);
      const attempt = this.transientAttempts.get(key) ?? 0;
      const delayMs =
        TRANSIENT_BACKOFF_MS[Math.min(attempt, TRANSIENT_BACKOFF_MS.length - 1)];
      this.transientAttempts.set(key, attempt + 1);
      const message = redactError(error);
      await this.deps.onTransientError?.(provider, slot, message, delayMs);
      if (!this.stopped && !this.waking) {
        this.scheduleSlotTimer(provider, slot, delayMs);
      }
      return { status: "error", error: message };
    }
  }

  private clearAllTimers(): void {
    for (const timer of this.timers.values()) {
      clearTimeout(timer);
    }
    this.timers.clear();
  }

  stop(): void {
    this.stopped = true;
    this.clearAllTimers();
    const done = this.resolveBarrierDone;
    this.resolveBarrierDone = null;
    done?.();
  }
}
