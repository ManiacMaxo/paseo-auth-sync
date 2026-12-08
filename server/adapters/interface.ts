import type { AuthRecordEnvelope } from "../../shared/types";

export interface ProviderAuthAdapter {
  readonly providerId: string;
  isSuppressed(env: NodeJS.ProcessEnv): boolean;
  readAll(): Promise<AuthRecordEnvelope[]>;
  writeSlot(envelope: AuthRecordEnvelope): Promise<void>;
  refreshSlot?(envelope: AuthRecordEnvelope): Promise<AuthRecordEnvelope | null>;
  watch(onChange: () => void, pollIntervalMs: number): () => void;
}

export class KeychainOverflowError extends Error {
  readonly providerId: string;

  constructor(providerId: string, message: string) {
    super(message);
    this.name = "KeychainOverflowError";
    this.providerId = providerId;
  }
}

export class InvalidGrantError extends Error {
  readonly providerId: string;
  readonly slot: string;

  constructor(providerId: string, slot: string, message: string) {
    super(message);
    this.name = "InvalidGrantError";
    this.providerId = providerId;
    this.slot = slot;
  }
}
