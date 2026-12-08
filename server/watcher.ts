import type { AuthRecordEnvelope } from "../shared/types";
import type { AdapterRegistry } from "./adapters/registry";
import type { AuthJournal } from "./journal";
import { redactError } from "./redact";

export interface CredentialWatcherOptions {
  adapters: AdapterRegistry;
  journal: AuthJournal;
  env?: NodeJS.ProcessEnv;
  isProviderWatched: (providerId: string) => boolean;
  onLocalChange: (envelope: AuthRecordEnvelope) => Promise<void>;
}

export class CredentialWatcher {
  private readonly options: CredentialWatcherOptions;
  private readonly env: NodeJS.ProcessEnv;
  private cleanups: Array<() => void> = [];
  private readonly scanning = new Set<string>();
  private stopped = false;

  constructor(options: CredentialWatcherOptions) {
    this.options = options;
    this.env = options.env ?? process.env;
  }

  start(pollIntervalMs: number): void {
    this.stop();
    this.stopped = false;

    for (const adapter of this.options.adapters.list()) {
      const cleanup = adapter.watch(() => {
        void this.scanProvider(adapter.providerId);
      }, pollIntervalMs);
      this.cleanups.push(cleanup);
    }
  }

  async scanProvider(providerId: string): Promise<void> {
    if (this.stopped) return;
    if (!this.options.isProviderWatched(providerId)) return;
    if (this.scanning.has(providerId)) return;

    const adapter = this.options.adapters.get(providerId);
    if (!adapter || adapter.isSuppressed(this.env)) return;

    this.scanning.add(providerId);
    try {
      const records = await adapter.readAll();
      for (const record of records) {
        const { provider, slot, payloadHash } = record.meta;
        if (this.options.journal.isSelfWriteHash(provider, slot, payloadHash)) {
          continue;
        }
        const existing = this.options.journal.getEntry(provider, slot);
        if (existing && existing.envelope.meta.payloadHash === payloadHash) {
          continue;
        }
        await this.options.onLocalChange(record);
      }
    } catch (error) {
      console.error(
        `[paseo-auth-sync] Watcher scan failed for ${providerId}: ${redactError(error)}`,
      );
    } finally {
      this.scanning.delete(providerId);
    }
  }

  stop(): void {
    this.stopped = true;
    for (const cleanup of this.cleanups.splice(0)) {
      try {
        cleanup();
      } catch {
      }
    }
  }
}
