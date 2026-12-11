import type { RpcInput, RpcOutput } from "@getpaseo/plugin";
import {
  MESH_SYNC_RPCS,
  type MeshSyncRpcMethod,
  type meshDigestRpc,
  type meshPullRpc,
  type meshPushRpc,
  type meshRefreshRpc,
  type uiPushLocalRpc,
  type uiRefreshNowRpc,
  type uiSyncNowRpc,
} from "../shared/contracts";
import {
  type AuthSyncSettings,
  DEFAULT_AUTH_SYNC_SETTINGS,
} from "../shared/settings";
import {
  type AuthRecordEnvelope,
  type AuthRecordMeta,
  PLUGIN_VERSION,
  type PeerStatus,
  type RevisionDecision,
  type SlotHealth,
  type SlotRef,
  type UiPeerStatus,
  type UiProviderGroupStatus,
  type UiSlotStatus,
  type UiStatusSnapshot,
  slotKey,
} from "../shared/types";
import { KeychainOverflowError } from "./adapters/interface";
import type { AdapterRegistry } from "./adapters/registry";
import {
  buildProviderSyncGroup,
  compareAscii,
  detectIncompleteMesh,
  electProviderLeader,
} from "./election";
import type { AuthJournal } from "./journal";
import {
  compareRevision,
  computeDigestDiff,
  filterMetasForProviders,
} from "./protocol";
import { redactError, redactMeta } from "./redact";
import { RefreshScheduler, computeRefreshTargetMs } from "./scheduler";
import {
  type MeshTransport,
  type PeerDescriptor,
  isProviderActiveInSnapshot,
} from "./transport/interface";
import { WakeMonitor } from "./wake-monitor";
import { CredentialWatcher } from "./watcher";

export interface NotificationSender {
  send(input: {
    title: string;
    body: string;
    key?: string;
    open?: { type: "screen"; screenId: string };
  }): Promise<unknown>;
}

export interface AuthSyncPluginEngineOptions {
  transport: MeshTransport;
  adapters: AdapterRegistry;
  journal: AuthJournal;
  notifications?: NotificationSender;
  initialSettings?: AuthSyncSettings;
  env?: NodeJS.ProcessEnv;
  now?: () => number;
  hookRefreshTimeoutMs?: number;
  hookWakeWaitTimeoutMs?: number;
  incompleteMeshNotifyDelayMs?: number;
}

export class AuthSyncPluginEngine {
  private readonly transport: MeshTransport;
  private readonly adapters: AdapterRegistry;
  private readonly journal: AuthJournal;
  private readonly notifications?: NotificationSender;
  private readonly env: NodeJS.ProcessEnv;
  private readonly now: () => number;
  private readonly hookRefreshTimeoutMs: number;
  private readonly hookWakeWaitTimeoutMs: number;
  private readonly incompleteMeshNotifyDelayMs: number;
  private readonly scheduler: RefreshScheduler;
  private readonly wakeMonitor: WakeMonitor;
  private readonly watcher: CredentialWatcher;
  private readonly statusListeners = new Set<(snapshot: UiStatusSnapshot) => void>();
  private readonly notifiedMissingPeers = new Set<string>();
  private readonly incompleteMeshTimers = new Map<string, ReturnType<typeof setTimeout>>();
  private readonly syncedMutualPeers = new Set<string>();
  private settings: AuthSyncSettings;
  private localEnabledProviders: string[] = [];
  private unsubPeers: (() => void) | null = null;
  private unsubProviders: (() => void) | null = null;
  private antiEntropyTimer: ReturnType<typeof setInterval> | null = null;
  private stopped = false;

  constructor(options: AuthSyncPluginEngineOptions) {
    this.transport = options.transport;
    this.adapters = options.adapters;
    this.journal = options.journal;
    this.notifications = options.notifications;
    this.env = options.env ?? process.env;
    this.now = options.now ?? (() => Date.now());
    this.hookRefreshTimeoutMs = options.hookRefreshTimeoutMs ?? 15_000;
    this.hookWakeWaitTimeoutMs = options.hookWakeWaitTimeoutMs ?? 10_000;
    this.incompleteMeshNotifyDelayMs =
      options.incompleteMeshNotifyDelayMs ?? 10_000;
    this.settings = options.initialSettings ?? DEFAULT_AUTH_SYNC_SETTINGS;

    this.scheduler = new RefreshScheduler({
      now: this.now,
      getSettings: () => this.settings,
      isSelfLeader: (provider) => this.isSelfLeader(provider),
      getLeaderServerId: (provider) => this.getProviderLeader(provider),
      getAllSlots: () =>
        this.journal.listEntries().map((entry) => ({
          envelope: entry.envelope,
          reauthRequired: entry.reauthRequired,
        })),
      getSlot: (provider, slot) => {
        const entry = this.journal.getEntry(provider, slot);
        if (!entry) return undefined;
        return {
          envelope: entry.envelope,
          reauthRequired: entry.reauthRequired,
        };
      },
      executeRefresh: async (envelope) => {
        const adapter = this.adapters.get(envelope.meta.provider);
        if (!adapter?.refreshSlot) return null;
        return adapter.refreshSlot(envelope);
      },
      persistAndBroadcast: async (envelope) => {
        await this.persistLocalEnvelope(envelope);
        await this.broadcastEnvelopeToGroup(envelope);
      },
      recheckPeersAfterInvalidGrant: async (provider, slot) =>
        this.recheckPeersForSlot(provider, slot),
      onReauthRequired: async (provider, slot, message) => {
        await this.journal.markReauthRequired(provider, slot, message);
        await this.sendNotification({
          title: `Re-authentication required for ${provider}`,
          body: `Slot ${slot} failed refresh and no peer holds a newer token.`,
          key: `reauth:${provider}:${slot}`,
        });
        this.emitStatus();
      },
      onTransientError: async (provider, slot, message) => {
        await this.journal.markError(provider, slot, message);
        this.emitStatus();
      },
      onStateChanged: () => this.emitStatus(),
    });

    this.wakeMonitor = new WakeMonitor({
      onWake: () => {
        void this.runWakeBarrierAndSync();
      },
    });

    this.watcher = new CredentialWatcher({
      adapters: this.adapters,
      journal: this.journal,
      env: this.env,
      isProviderWatched: (providerId) => this.isProviderLocallyActive(providerId),
      onLocalChange: async (envelope) => {
        await this.handleLocalStoreChange(envelope);
      },
    });
  }

  async start(): Promise<void> {
    this.stopped = false;
    await this.journal.load();
    this.transport.setReverseRpcHandler?.((fromServerId, method, input) =>
      this.handleReverseRpc(fromServerId, method, input),
    );
    await this.transport.start();
    if (this.stopped) return;
    await this.refreshLocalProviders();
    await this.pushLocalPeerStateToTransport();
    await this.seedLocalAdapters();

    this.unsubPeers = this.transport.onPeersChanged(() => {
      this.handleTopologyChange();
    });
    this.unsubProviders = this.transport.onProvidersChanged(() => {
      void this.refreshLocalProviders().then(async () => {
        await this.pushLocalPeerStateToTransport();
        this.handleTopologyChange();
      });
    });

    this.wakeMonitor.start();
    this.watcher.start(this.settings.keychainPollIntervalSeconds * 1_000);
    this.startAntiEntropyTimer();
    await this.runWakeBarrierAndSync();
  }

  async stop(): Promise<void> {
    this.stopped = true;
    this.wakeMonitor.stop();
    this.watcher.stop();
    this.scheduler.stop();
    for (const timer of this.incompleteMeshTimers.values()) {
      clearTimeout(timer);
    }
    this.incompleteMeshTimers.clear();
    if (this.antiEntropyTimer !== null) {
      clearInterval(this.antiEntropyTimer);
      this.antiEntropyTimer = null;
    }
    this.unsubPeers?.();
    this.unsubPeers = null;
    this.unsubProviders?.();
    this.unsubProviders = null;
    await this.transport.stop();
    await this.journal.flush();
  }

  updateSettings(nextSettings: AuthSyncSettings): void {
    const pollChanged =
      nextSettings.keychainPollIntervalSeconds !==
      this.settings.keychainPollIntervalSeconds;
    const antiEntropyChanged =
      nextSettings.antiEntropyIntervalSeconds !==
      this.settings.antiEntropyIntervalSeconds;
    const enabledChanged = nextSettings.enabled !== this.settings.enabled;
    const prevExcluded = [...this.settings.excludeProviders].sort(compareAscii);
    const nextExcluded = [...nextSettings.excludeProviders].sort(compareAscii);
    const excludeChanged =
      prevExcluded.length !== nextExcluded.length ||
      prevExcluded.some((value, index) => value !== nextExcluded[index]);

    this.settings = nextSettings;

    if (pollChanged && !this.stopped) {
      this.watcher.start(this.settings.keychainPollIntervalSeconds * 1_000);
    }
    if (antiEntropyChanged && !this.stopped) {
      this.startAntiEntropyTimer();
    }
    if ((excludeChanged || enabledChanged) && !this.stopped) {
      void this.pushLocalPeerStateToTransport();
    }
    this.scheduler.noteLeadershipSnapshot(this.adapters.providerIds());
    this.scheduler.rescheduleAll();
    this.emitStatus();
  }

  getSettings(): AuthSyncSettings {
    return this.settings;
  }

  private startAntiEntropyTimer(): void {
    if (this.antiEntropyTimer !== null) {
      clearInterval(this.antiEntropyTimer);
      this.antiEntropyTimer = null;
    }
    const intervalMs = this.settings.antiEntropyIntervalSeconds * 1_000;
    this.antiEntropyTimer = setInterval(() => {
      if (!this.stopped && this.settings.enabled && !this.scheduler.isWaking) {
        void this.syncAllPeers();
      }
    }, intervalMs);
    if (typeof this.antiEntropyTimer === "object" && "unref" in this.antiEntropyTimer) {
      this.antiEntropyTimer.unref();
    }
  }

  private async refreshLocalProviders(): Promise<void> {
    try {
      const entries = await this.transport.listLocalProviders();
      this.localEnabledProviders = entries
        .filter(isProviderActiveInSnapshot)
        .map((entry) => entry.id)
        .sort(compareAscii);
    } catch (error) {
      console.error(
        `[paseo-auth-sync] Failed to read local providers: ${redactError(error)}`,
      );
    }
  }

  private isProviderLocallyActive(providerId: string): boolean {
    if (!this.settings.enabled) return false;
    if (this.settings.excludeProviders.includes(providerId)) return false;
    if (!this.localEnabledProviders.includes(providerId)) return false;
    const adapter = this.adapters.get(providerId);
    if (!adapter || adapter.isSuppressed(this.env)) return false;
    return true;
  }

  private getProviderSyncGroup(providerId: string): string[] {
    const adapter = this.adapters.get(providerId);
    const localProviders =
      adapter && !adapter.isSuppressed(this.env) && this.settings.enabled
        ? this.localEnabledProviders
        : [];
    return buildProviderSyncGroup({
      provider: providerId,
      selfServerId: this.transport.selfServerId,
      selfEnabledProviders: localProviders,
      selfExcludedProviders: this.settings.excludeProviders,
      supportedProviders: this.adapters.providerIds(),
      peers: this.transport.listPeers(),
    });
  }

  private getProviderLeader(providerId: string): string | null {
    return electProviderLeader(this.getProviderSyncGroup(providerId));
  }

  private isSelfLeader(providerId: string): boolean {
    const selfId = this.transport.selfServerId;
    if (!selfId) return false;
    return this.getProviderLeader(providerId) === selfId;
  }

  private async pushLocalPeerStateToTransport(): Promise<void> {
    if (this.stopped) return;
    const enabledProviders = this.settings.enabled
      ? this.localEnabledProviders.filter((id) => {
          const adapter = this.adapters.get(id);
          return Boolean(adapter && !adapter.isSuppressed(this.env));
        })
      : [];
    const excludedProviders = [...this.settings.excludeProviders].sort(compareAscii);
    await this.transport.updateLocalPeerState?.({
      enabledProviders,
      excludedProviders,
    });
  }

  private async handleReverseRpc(
    fromServerId: string,
    method: MeshSyncRpcMethod,
    input: unknown,
  ): Promise<unknown> {
    switch (method) {
      case "mesh.digest": {
        const parsed = MESH_SYNC_RPCS["mesh.digest"].input.parse(input);
        if (parsed.fromServerId !== fromServerId) {
          throw new Error(`Sender mismatch on ${method}: expected ${fromServerId}`);
        }
        return this.handleMeshDigest(parsed);
      }
      case "mesh.pull": {
        const parsed = MESH_SYNC_RPCS["mesh.pull"].input.parse(input);
        if (parsed.fromServerId !== fromServerId) {
          throw new Error(`Sender mismatch on ${method}: expected ${fromServerId}`);
        }
        return this.handleMeshPull(parsed);
      }
      case "mesh.push": {
        const parsed = MESH_SYNC_RPCS["mesh.push"].input.parse(input);
        if (parsed.fromServerId !== fromServerId) {
          throw new Error(`Sender mismatch on ${method}: expected ${fromServerId}`);
        }
        return this.handleMeshPush(parsed);
      }
      case "mesh.refresh": {
        const parsed = MESH_SYNC_RPCS["mesh.refresh"].input.parse(input);
        if (parsed.fromServerId !== fromServerId) {
          throw new Error(`Sender mismatch on ${method}: expected ${fromServerId}`);
        }
        return this.handleMeshRefresh(parsed);
      }
    }
  }

  private sendIncompleteMeshNotification(missingId: string): Promise<void> {
    return this.sendNotification({
      title: "Incomplete Paseo auth sync mesh",
      body: `Peer ${missingId} is visible through another host but has no direct link in either direction.`,
      key: `incomplete-mesh:${missingId}`,
    });
  }

  private handleTopologyChange(): void {
    const peers = this.transport.listPeers();
    const report = detectIncompleteMesh(this.transport.selfServerId, peers);
    const missingSet = new Set(report.missingDirectPeers);

    for (const [id, timer] of this.incompleteMeshTimers.entries()) {
      if (!missingSet.has(id)) {
        clearTimeout(timer);
        this.incompleteMeshTimers.delete(id);
      }
    }
    for (const id of [...this.notifiedMissingPeers]) {
      if (!missingSet.has(id)) {
        this.notifiedMissingPeers.delete(id);
      }
    }

    for (const missingId of report.missingDirectPeers) {
      if (this.notifiedMissingPeers.has(missingId)) continue;
      if (this.incompleteMeshNotifyDelayMs <= 0) {
        this.notifiedMissingPeers.add(missingId);
        void this.sendIncompleteMeshNotification(missingId);
        continue;
      }
      if (this.incompleteMeshTimers.has(missingId)) continue;
      const timer = setTimeout(() => {
        this.incompleteMeshTimers.delete(missingId);
        if (this.stopped) return;
        const latest = detectIncompleteMesh(
          this.transport.selfServerId,
          this.transport.listPeers(),
        );
        if (
          latest.missingDirectPeers.includes(missingId) &&
          !this.notifiedMissingPeers.has(missingId)
        ) {
          this.notifiedMissingPeers.add(missingId);
          void this.sendIncompleteMeshNotification(missingId);
        }
      }, this.incompleteMeshNotifyDelayMs);
      if (typeof timer === "object" && "unref" in timer) {
        timer.unref();
      }
      this.incompleteMeshTimers.set(missingId, timer);
    }

    const activeMutualIds = new Set<string>();
    const newlyConnectedPeers: PeerDescriptor[] = [];
    for (const peer of peers) {
      if (peer.online && peer.hasPlugin && peer.channelReady) {
        activeMutualIds.add(peer.serverId);
        if (!this.syncedMutualPeers.has(peer.serverId)) {
          this.syncedMutualPeers.add(peer.serverId);
          newlyConnectedPeers.push(peer);
        }
      }
    }
    for (const id of [...this.syncedMutualPeers]) {
      if (!activeMutualIds.has(id)) {
        this.syncedMutualPeers.delete(id);
      }
    }

    this.scheduler.noteLeadershipSnapshot(this.adapters.providerIds());
    if (!this.scheduler.isWaking) {
      this.scheduler.rescheduleAll();
      if (this.settings.enabled && newlyConnectedPeers.length > 0) {
        void Promise.allSettled(
          newlyConnectedPeers.map((peer) => this.syncWithPeer(peer)),
        ).then(() => {
          this.emitStatus();
        });
      }
    }
    this.emitStatus();
  }

  private async seedLocalAdapters(): Promise<void> {
    for (const adapter of this.adapters.list()) {
      if (!this.isProviderLocallyActive(adapter.providerId)) continue;
      try {
        const records = await adapter.readAll();
        for (const record of records) {
          const existing = this.journal.getEntry(
            record.meta.provider,
            record.meta.slot,
          );
          if (!existing) {
            await this.journal.putEnvelope(record, { clearErrors: true });
            continue;
          }
          if (existing.envelope.meta.payloadHash !== record.meta.payloadHash) {
            const bumped: AuthRecordEnvelope = {
              meta: {
                ...record.meta,
                generation: existing.envelope.meta.generation + 1,
                source: "login",
                originServerId: this.transport.selfServerId || record.meta.originServerId,
              },
              payload: record.payload,
            };
            await this.journal.putEnvelope(bumped, { clearErrors: true });
          }
        }
      } catch (error) {
        console.error(
          `[paseo-auth-sync] Failed to seed ${adapter.providerId}: ${redactError(error)}`,
        );
      }
    }
  }

  private async runWakeBarrierAndSync(): Promise<void> {
    await this.scheduler.runWakeBarrier(async () => {
      const result = await this.syncAllPeers();
      this.scheduler.noteLeadershipSnapshot(this.adapters.providerIds());
      return { onlinePeers: result.syncedPeers };
    });
  }

  private async handleLocalStoreChange(
    record: AuthRecordEnvelope,
  ): Promise<void> {
    const { provider, slot } = record.meta;
    const existing = this.journal.getEntry(provider, slot);
    const groupFingerprint = this.journal.getGroupFingerprint(provider);
    const incomingFingerprint = record.meta.accountFingerprint;

    if (
      this.settings.warnOnAccountMismatch &&
      groupFingerprint &&
      incomingFingerprint &&
      groupFingerprint !== incomingFingerprint
    ) {
      const heldEnvelope: AuthRecordEnvelope = {
        meta: {
          ...record.meta,
          generation: existing ? existing.envelope.meta.generation : 1,
          originServerId: this.transport.selfServerId || record.meta.originServerId,
          source: "login",
        },
        payload: record.payload,
      };
      await this.journal.putEnvelope(heldEnvelope, {
        clearErrors: false,
        groupAccountFingerprint: groupFingerprint,
      });
      await this.journal.markAccountMismatch(
        provider,
        slot,
        "Local account differs from group account fingerprint; auto-push paused until manual Push local",
      );
      await this.sendNotification({
        title: `Account mismatch on ${provider}`,
        body: `Local login for ${provider}/${slot} does not match the mesh account. Use Push local to override.`,
        key: `mismatch:${provider}:${slot}`,
      });
      this.emitStatus();
      return;
    }

    const nextGeneration = (existing?.envelope.meta.generation ?? 0) + 1;
    const nextEnvelope: AuthRecordEnvelope = {
      meta: {
        ...record.meta,
        generation: nextGeneration,
        updatedAtMs: this.now(),
        originServerId: this.transport.selfServerId || record.meta.originServerId,
        source: "login",
      },
      payload: record.payload,
    };

    await this.journal.putEnvelope(nextEnvelope, { clearErrors: true });
    this.scheduler.clearSlotBackoff(provider, slot);
    this.scheduler.rescheduleAll();
    await this.broadcastEnvelopeToGroup(nextEnvelope);
    this.emitStatus();
  }

  private async persistLocalEnvelope(envelope: AuthRecordEnvelope): Promise<void> {
    const { provider, slot, payloadHash } = envelope.meta;
    await this.journal.putEnvelope(envelope, {
      lastSyncAtMs: this.now(),
      clearErrors: true,
    });
    this.journal.recordSelfWriteHash(provider, slot, payloadHash);
    const adapter = this.adapters.get(provider);
    if (!adapter) return;
    try {
      await adapter.writeSlot(envelope);
    } catch (error) {
      if (error instanceof KeychainOverflowError) {
        await this.journal.markError(provider, slot, error);
        await this.sendNotification({
          title: `Keychain overflow on ${provider}`,
          body: redactError(error),
          key: `overflow:${provider}:${slot}`,
        });
      }
      throw error;
    }
  }

  private async applyReceivedEnvelope(
    envelope: AuthRecordEnvelope,
  ): Promise<RevisionDecision> {
    const { provider, slot } = envelope.meta;
    if (!this.isProviderLocallyActive(provider)) {
      return "ignore";
    }
    const localMeta = this.journal.getMeta(provider, slot);
    const decision = compareRevision(envelope.meta, localMeta);
    if (decision === "ignore") {
      return "ignore";
    }
    if (decision === "advance_meta_only") {
      await this.journal.advanceMetaOnly(envelope.meta, this.now());
      this.scheduler.clearSlotBackoff(provider, slot);
      this.scheduler.rescheduleAll();
      return "advance_meta_only";
    }
    const adapter = this.adapters.get(provider);
    if (adapter) {
      this.journal.recordSelfWriteHash(provider, slot, envelope.meta.payloadHash);
      try {
        await adapter.writeSlot(envelope);
      } catch (error) {
        if (error instanceof KeychainOverflowError) {
          await this.journal.markError(provider, slot, error);
          await this.sendNotification({
            title: `Keychain overflow on ${provider}`,
            body: redactError(error),
            key: `overflow:${provider}:${slot}`,
          });
          this.emitStatus();
        }
        console.error(
          `[paseo-auth-sync] Failed to write ${provider}/${slot}: ${redactError(error)}`,
        );
        return "ignore";
      }
    }
    await this.journal.putEnvelope(envelope, {
      lastSyncAtMs: this.now(),
      clearErrors: true,
    });
    this.scheduler.clearSlotBackoff(provider, slot);
    this.scheduler.rescheduleAll();
    return "apply";
  }

  private getVerifiedPeer(serverId: string): PeerDescriptor | null {
    const peer = this.transport
      .listPeers()
      .find((entry) => entry.serverId === serverId);
    if (!peer || !peer.online || !peer.hasPlugin || !peer.channelReady) {
      return null;
    }
    return peer;
  }

  private sharedProvidersWithPeer(
    peer: PeerDescriptor,
    providerFilter?: string,
  ): Set<string> {
    const shared = new Set<string>();
    for (const provider of this.adapters.providerIds()) {
      if (providerFilter && provider !== providerFilter) continue;
      if (!this.isProviderLocallyActive(provider)) continue;
      if (!peer.enabledProviders.includes(provider)) continue;
      if (peer.excludedProviders?.includes(provider)) continue;
      shared.add(provider);
    }
    return shared;
  }

  private async broadcastEnvelopeToGroup(
    envelope: AuthRecordEnvelope,
  ): Promise<number> {
    const { provider } = envelope.meta;
    const peers = this.transport.listPeers().filter((peer) => {
      if (!peer.online || !peer.hasPlugin || !peer.channelReady) return false;
      if (!peer.enabledProviders.includes(provider)) return false;
      if (peer.excludedProviders?.includes(provider)) return false;
      return true;
    });

    const results = await Promise.allSettled(
      peers.map((peer) =>
        this.transport.invoke<
          RpcInput<typeof meshPushRpc>,
          RpcOutput<typeof meshPushRpc>
        >(peer.serverId, "mesh.push", {
          fromServerId: this.transport.selfServerId,
          envelopes: [envelope],
        }),
      ),
    );

    let pushed = 0;
    for (const res of results) {
      if (res.status === "fulfilled") {
        pushed += 1;
      }
    }
    if (pushed > 0) {
      await this.journal.setLastSyncAtMs(this.now());
    }
    return pushed;
  }

  async syncAllPeers(providerFilter?: string): Promise<{
    syncedPeers: number;
    updatedSlots: number;
    errors: string[];
  }> {
    if (!this.settings.enabled) {
      return { syncedPeers: 0, updatedSlots: 0, errors: [] };
    }

    const peers = this.transport
      .listPeers()
      .filter((peer) => peer.online && peer.hasPlugin && peer.channelReady);

    let syncedPeers = 0;
    let updatedSlots = 0;
    const errors: string[] = [];

    const outcomes = await Promise.allSettled(
      peers.map((peer) => this.syncWithPeer(peer, providerFilter)),
    );

    for (let i = 0; i < outcomes.length; i += 1) {
      const outcome = outcomes[i];
      if (outcome.status === "fulfilled") {
        syncedPeers += 1;
        updatedSlots += outcome.value;
      } else {
        errors.push(
          `${peers[i].serverId}: ${redactError(outcome.reason)}`,
        );
      }
    }

    if (syncedPeers > 0) {
      await this.journal.setLastSyncAtMs(this.now());
    }
    this.emitStatus();
    return { syncedPeers, updatedSlots, errors };
  }

  private async syncWithPeer(
    peer: PeerDescriptor,
    providerFilter?: string,
  ): Promise<number> {
    const sharedProviders = this.sharedProvidersWithPeer(peer, providerFilter);
    if (sharedProviders.size === 0) return 0;

    const localMetas = filterMetasForProviders(
      this.journal.listMetas(),
      sharedProviders,
    );

    const digestResponse = await this.transport.invoke<
      RpcInput<typeof meshDigestRpc>,
      RpcOutput<typeof meshDigestRpc>
    >(peer.serverId, "mesh.digest", {
      fromServerId: this.transport.selfServerId,
      records: localMetas,
    });

    const remoteMetas = filterMetasForProviders(
      digestResponse.records,
      sharedProviders,
    );
    const diff = computeDigestDiff(localMetas, remoteMetas);
    let updatedSlots = 0;

    for (const meta of diff.advanceMetaOnly) {
      const advanced = await this.journal.advanceMetaOnly(meta, this.now());
      if (advanced) updatedSlots += 1;
    }

    if (diff.toPull.length > 0) {
      const pullResponse = await this.transport.invoke<
        RpcInput<typeof meshPullRpc>,
        RpcOutput<typeof meshPullRpc>
      >(peer.serverId, "mesh.pull", {
        fromServerId: this.transport.selfServerId,
        slots: diff.toPull,
      });

      for (const envelope of pullResponse.envelopes) {
        if (!sharedProviders.has(envelope.meta.provider)) continue;
        const decision = await this.applyReceivedEnvelope(envelope);
        if (decision === "apply" || decision === "advance_meta_only") {
          updatedSlots += 1;
        }
      }
    }

    const pushKeys = new Set<string>();
    const slotsToPush: SlotRef[] = [];
    for (const ref of [...diff.toPush, ...digestResponse.requestedSlots]) {
      if (!sharedProviders.has(ref.provider)) continue;
      const key = slotKey(ref.provider, ref.slot);
      if (pushKeys.has(key)) continue;
      pushKeys.add(key);
      slotsToPush.push(ref);
    }

    if (slotsToPush.length > 0) {
      const envelopes: AuthRecordEnvelope[] = [];
      for (const ref of slotsToPush) {
        const entry = this.journal.getEntry(ref.provider, ref.slot);
        if (!entry || entry.accountMismatch) continue;
        envelopes.push(entry.envelope);
      }
      if (envelopes.length > 0) {
        await this.transport.invoke<
          RpcInput<typeof meshPushRpc>,
          RpcOutput<typeof meshPushRpc>
        >(peer.serverId, "mesh.push", {
          fromServerId: this.transport.selfServerId,
          envelopes,
        });
      }
    }

    return updatedSlots;
  }

  private async recheckPeersForSlot(
    provider: string,
    slot: string,
  ): Promise<AuthRecordEnvelope | null> {
    const beforeMeta = this.journal.getMeta(provider, slot);
    await this.syncAllPeers(provider);
    const afterEntry = this.journal.getEntry(provider, slot);
    if (!afterEntry) return null;
    if (!beforeMeta) return afterEntry.envelope;
    const decision = compareRevision(afterEntry.envelope.meta, beforeMeta);
    if (decision === "apply" || decision === "advance_meta_only") {
      return afterEntry.envelope;
    }
    return null;
  }

  async handleMeshDigest(
    input: RpcInput<typeof meshDigestRpc>,
  ): Promise<RpcOutput<typeof meshDigestRpc>> {
    const peer = this.getVerifiedPeer(input.fromServerId);
    if (!peer) {
      throw new Error(`Unverified peer ${input.fromServerId} rejected on mesh.digest`);
    }

    const sharedProviders = this.sharedProvidersWithPeer(peer);
    const localMetas = filterMetasForProviders(
      this.journal.listMetas(),
      sharedProviders,
    );
    const remoteMetas = filterMetasForProviders(input.records, sharedProviders);
    const diff = computeDigestDiff(localMetas, remoteMetas);

    for (const meta of diff.advanceMetaOnly) {
      await this.journal.advanceMetaOnly(meta, this.now());
    }

    return {
      serverId: this.transport.selfServerId,
      records: localMetas,
      requestedSlots: diff.toPull,
    };
  }

  async handleMeshPull(
    input: RpcInput<typeof meshPullRpc>,
  ): Promise<RpcOutput<typeof meshPullRpc>> {
    const peer = this.getVerifiedPeer(input.fromServerId);
    if (!peer) {
      throw new Error(`Unverified peer ${input.fromServerId} rejected on mesh.pull`);
    }

    const sharedProviders = this.sharedProvidersWithPeer(peer);
    const envelopes: AuthRecordEnvelope[] = [];
    for (const ref of input.slots) {
      if (!sharedProviders.has(ref.provider)) continue;
      const entry = this.journal.getEntry(ref.provider, ref.slot);
      if (!entry || entry.accountMismatch) continue;
      envelopes.push(entry.envelope);
    }

    return {
      serverId: this.transport.selfServerId,
      envelopes,
    };
  }

  async handleMeshPush(
    input: RpcInput<typeof meshPushRpc>,
  ): Promise<RpcOutput<typeof meshPushRpc>> {
    const peer = this.getVerifiedPeer(input.fromServerId);
    if (!peer) {
      throw new Error(`Unverified peer ${input.fromServerId} rejected on mesh.push`);
    }

    const sharedProviders = this.sharedProvidersWithPeer(peer);
    const results: Array<{
      provider: string;
      slot: string;
      decision: RevisionDecision;
    }> = [];

    for (const envelope of input.envelopes) {
      if (!sharedProviders.has(envelope.meta.provider)) {
        results.push({
          provider: envelope.meta.provider,
          slot: envelope.meta.slot,
          decision: "ignore",
        });
        continue;
      }
      const decision = await this.applyReceivedEnvelope(envelope);
      results.push({
        provider: envelope.meta.provider,
        slot: envelope.meta.slot,
        decision,
      });
    }

    if (results.some((r) => r.decision !== "ignore")) {
      await this.journal.setLastSyncAtMs(this.now());
      this.emitStatus();
    }

    return {
      serverId: this.transport.selfServerId,
      results,
    };
  }

  async handleMeshRefresh(
    input: RpcInput<typeof meshRefreshRpc>,
  ): Promise<RpcOutput<typeof meshRefreshRpc>> {
    const peer = this.getVerifiedPeer(input.fromServerId);
    if (!peer) {
      throw new Error(`Unverified peer ${input.fromServerId} rejected on mesh.refresh`);
    }

    const sharedProviders = this.sharedProvidersWithPeer(peer);
    if (!sharedProviders.has(input.provider)) {
      return {
        envelope: null,
        status: "unsupported",
        error: "Provider is not shared with caller",
      };
    }

    if (!this.isSelfLeader(input.provider)) {
      return {
        envelope: null,
        status: "not_leader",
      };
    }

    const outcome = await this.scheduler.refreshSlot(input.provider, input.slot, {
      minExpiresAtMs: input.minExpiresAtMs,
    });
    const status =
      outcome.status === "recovered" ? "refreshed" : outcome.status;
    return {
      envelope: outcome.envelope ?? null,
      status,
      ...(outcome.error ? { error: outcome.error } : {}),
    };
  }

  async handleAgentOpenBefore(provider: string): Promise<void> {
    if (!this.isProviderLocallyActive(provider)) return;

    try {
      if (this.scheduler.isWaking) {
        await this.scheduler.waitForWakeBarrier(this.hookWakeWaitTimeoutMs);
      }

      const entries = this.journal
        .listEntriesForProvider(provider)
        .filter(
          (entry) =>
            entry.envelope.meta.kind === "oauth" &&
            entry.envelope.meta.hasRefreshToken &&
            !entry.reauthRequired,
        );

      if (entries.length === 0) return;

      const leaderId = this.getProviderLeader(provider);
      if (!leaderId || leaderId === this.transport.selfServerId) return;

      const dueSlots = entries.filter((entry) =>
        this.scheduler.isSlotDueOrNearExpiry(entry.envelope),
      );
      if (dueSlots.length === 0) return;

      await Promise.all(
        dueSlots.map(async (entry) => {
          const { slot } = entry.envelope.meta;
          let timer: ReturnType<typeof setTimeout> | null = null;
          try {
            const response = await Promise.race([
              this.transport.invoke<
                RpcInput<typeof meshRefreshRpc>,
                RpcOutput<typeof meshRefreshRpc>
              >(leaderId, "mesh.refresh", {
                fromServerId: this.transport.selfServerId,
                provider,
                slot,
                minExpiresAtMs: this.now() + 60_000,
              }),
              new Promise<never>((_resolve, reject) => {
                timer = setTimeout(
                  () => reject(new Error("Leader refresh timed out")),
                  this.hookRefreshTimeoutMs,
                );
              }),
            ]);
            if (response.envelope) {
              await this.applyReceivedEnvelope(response.envelope);
              this.emitStatus();
            }
          } catch (error) {
            console.error(
              `[paseo-auth-sync] Pre-launch refresh failed open for ${provider}/${slot}: ${redactError(error)}`,
            );
          } finally {
            if (timer !== null) clearTimeout(timer);
          }
        }),
      );
    } catch (error) {
      console.error(
        `[paseo-auth-sync] Pre-launch check failed open for ${provider}: ${redactError(error)}`,
      );
    }
  }

  async handleUiSyncNow(
    input: RpcInput<typeof uiSyncNowRpc>,
  ): Promise<RpcOutput<typeof uiSyncNowRpc>> {
    await this.refreshLocalProviders();
    const res = await this.syncAllPeers(input.provider);
    return {
      ok: res.errors.length === 0,
      syncedPeers: res.syncedPeers,
      updatedSlots: res.updatedSlots,
      errors: res.errors,
    };
  }

  async handleUiRefreshNow(
    input: RpcInput<typeof uiRefreshNowRpc>,
  ): Promise<RpcOutput<typeof uiRefreshNowRpc>> {
    const leaderId = this.getProviderLeader(input.provider);
    if (!leaderId) {
      return {
        ok: false,
        status: "error",
        error: `No active sync group leader for ${input.provider}`,
      };
    }

    if (leaderId === this.transport.selfServerId) {
      const outcome = await this.scheduler.refreshSlot(
        input.provider,
        input.slot,
        { force: true },
      );
      this.emitStatus();
      return {
        ok:
          outcome.status === "refreshed" ||
          outcome.status === "fresh" ||
          outcome.status === "recovered",
        status: outcome.status,
        ...(outcome.error ? { error: outcome.error } : {}),
      };
    }

    try {
      const response = await this.transport.invoke<
        RpcInput<typeof meshRefreshRpc>,
        RpcOutput<typeof meshRefreshRpc>
      >(leaderId, "mesh.refresh", {
        fromServerId: this.transport.selfServerId,
        provider: input.provider,
        slot: input.slot,
      });
      if (response.envelope) {
        await this.applyReceivedEnvelope(response.envelope);
        this.emitStatus();
      }
      return {
        ok: response.status === "refreshed" || response.status === "fresh",
        status: response.status,
        ...(response.error ? { error: response.error } : {}),
      };
    } catch (error) {
      return {
        ok: false,
        status: "error",
        error: redactError(error),
      };
    }
  }

  async handleUiPushLocal(
    input: RpcInput<typeof uiPushLocalRpc>,
  ): Promise<RpcOutput<typeof uiPushLocalRpc>> {
    const adapter = this.adapters.get(input.provider);
    if (!adapter) {
      return {
        ok: false,
        pushedPeers: 0,
        error: `Unsupported provider: ${input.provider}`,
      };
    }
    if (adapter.isSuppressed(this.env)) {
      return {
        ok: false,
        pushedPeers: 0,
        error: `Provider ${input.provider} is suppressed by daemon environment`,
      };
    }

    const records = await adapter.readAll();
    const match = records.find((record) => record.meta.slot === input.slot);
    if (!match) {
      return {
        ok: false,
        pushedPeers: 0,
        error: `Local credential not found for ${input.provider}/${input.slot}`,
      };
    }

    const existing = this.journal.getEntry(input.provider, input.slot);
    const nextGeneration = (existing?.envelope.meta.generation ?? 0) + 1;
    const envelope: AuthRecordEnvelope = {
      meta: {
        ...match.meta,
        generation: nextGeneration,
        updatedAtMs: this.now(),
        originServerId: this.transport.selfServerId || match.meta.originServerId,
        source: "login",
      },
      payload: match.payload,
    };

    await this.journal.putEnvelope(envelope, {
      clearErrors: true,
      groupAccountFingerprint:
        input.forceAccountMismatch !== false
          ? envelope.meta.accountFingerprint
          : existing?.groupAccountFingerprint,
    });
    const pushedPeers = await this.broadcastEnvelopeToGroup(envelope);
    this.scheduler.clearSlotBackoff(input.provider, input.slot);
    this.scheduler.rescheduleAll();
    this.emitStatus();
    console.log(
      `[paseo-auth-sync] Pushed local credential ${JSON.stringify(redactMeta(envelope.meta))} to ${pushedPeers} peer(s)`,
    );

    return {
      ok: true,
      pushedPeers,
      generation: nextGeneration,
    };
  }

  getUiStatus(): UiStatusSnapshot {
    const nowMs = this.now();
    const peersRaw = this.transport.listPeers();
    const meshReport = detectIncompleteMesh(this.transport.selfServerId, peersRaw);

    const peers: UiPeerStatus[] = peersRaw
      .map((peer) => {
        const missing = meshReport.byReportingPeer.get(peer.serverId) ?? [];
        let status: PeerStatus = "offline";
        if (!peer.online) {
          status = "offline";
        } else if (!peer.hasPlugin) {
          status = "no_plugin";
        } else if (missing.length > 0 || !peer.channelReady) {
          status = "incomplete_mesh";
        } else {
          status = "online";
        }
        return {
          serverId: peer.serverId,
          label: peer.label,
          status,
          online: peer.online,
          hasPlugin: peer.hasPlugin,
          channelReady: peer.channelReady,
          linkDirection: peer.linkDirection,
          enabledProviders: [...peer.enabledProviders].sort(compareAscii),
          missingDirectPeers: missing,
        };
      })
      .sort((a, b) => compareAscii(a.serverId, b.serverId));

    const providers: UiProviderGroupStatus[] = this.adapters
      .list()
      .map((adapter) => {
        const provider = adapter.providerId;
        const localSuppressed = adapter.isSuppressed(this.env);
        const localExcluded = this.settings.excludeProviders.includes(provider);
        const localEnabled = this.localEnabledProviders.includes(provider);
        const memberServerIds = this.getProviderSyncGroup(provider);
        const leaderServerId = electProviderLeader(memberServerIds);

        const slots: UiSlotStatus[] = this.journal
          .listEntriesForProvider(provider)
          .map((entry) => {
            const meta = entry.envelope.meta;
            let health: SlotHealth = "ok";
            if (localSuppressed) {
              health = "suppressed";
            } else if (entry.reauthRequired) {
              health = "reauth_required";
            } else if (entry.accountMismatch) {
              health = "account_mismatch";
            } else if (entry.lastError) {
              health = "error";
            } else if (
              meta.kind === "oauth" &&
              meta.expiresAtMs !== undefined
            ) {
              const targetMs = computeRefreshTargetMs(
                entry.envelope,
                this.settings,
                nowMs,
              );
              if (meta.expiresAtMs <= nowMs) {
                health = "expired";
              } else if (targetMs !== null && targetMs <= nowMs) {
                health = "expiring";
              }
            }

            return {
              provider: meta.provider,
              slot: meta.slot,
              kind: meta.kind,
              health,
              generation: meta.generation,
              updatedAtMs: meta.updatedAtMs,
              ...(meta.expiresAtMs !== undefined
                ? { expiresAtMs: meta.expiresAtMs }
                : {}),
              hasRefreshToken: meta.hasRefreshToken,
              originServerId: meta.originServerId,
              accountFingerprint: meta.accountFingerprint,
              payloadHashPrefix: meta.payloadHash.slice(0, 8),
              ...(entry.lastSyncAtMs !== undefined
                ? { lastSyncAtMs: entry.lastSyncAtMs }
                : {}),
              ...(entry.lastError ? { lastError: entry.lastError } : {}),
            };
          })
          .sort((a, b) => compareAscii(a.slot, b.slot));

        return {
          provider,
          localEnabled,
          localSuppressed,
          localExcluded,
          leaderServerId,
          isSelfLeader:
            leaderServerId !== null &&
            leaderServerId === this.transport.selfServerId,
          memberServerIds,
          slots,
        };
      });

    const lastSyncAtMs = this.journal.getLastSyncAtMs();
    return {
      selfServerId: this.transport.selfServerId,
      selfLabel: this.transport.selfLabel,
      pluginVersion: PLUGIN_VERSION,
      waking: this.scheduler.isWaking,
      enabled: this.settings.enabled,
      incompleteMeshPeers: meshReport.missingDirectPeers,
      peers,
      providers,
      ...(lastSyncAtMs !== undefined ? { lastSyncAtMs } : {}),
      updatedAtMs: nowMs,
    };
  }

  subscribeStatus(listener: (snapshot: UiStatusSnapshot) => void): () => void {
    this.statusListeners.add(listener);
    listener(this.getUiStatus());
    return () => {
      this.statusListeners.delete(listener);
    };
  }

  private emitStatus(): void {
    if (this.statusListeners.size === 0) return;
    const snapshot = this.getUiStatus();
    for (const listener of this.statusListeners) {
      try {
        listener(snapshot);
      } catch {
      }
    }
  }

  private async sendNotification(input: {
    title: string;
    body: string;
    key?: string;
  }): Promise<void> {
    if (!this.notifications) return;
    try {
      await this.notifications.send({
        ...input,
        open: { type: "screen", screenId: "status" },
      });
    } catch {
    }
  }
}
