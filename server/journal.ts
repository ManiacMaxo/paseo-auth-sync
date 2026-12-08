import { randomBytes } from "node:crypto";
import { promises as fs } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import {
  type AuthRecordEnvelope,
  type AuthRecordMeta,
  PLUGIN_ID,
  slotKey,
} from "../shared/types";
import { redactError } from "./redact";

export interface JournalSlotEntry {
  envelope: AuthRecordEnvelope;
  lastSyncAtMs?: number;
  reauthRequired?: boolean;
  accountMismatch?: boolean;
  lastError?: string;
  groupAccountFingerprint?: string;
}

interface JournalFileSchema {
  version: 1;
  lastSyncAtMs?: number;
  records: Record<string, JournalSlotEntry>;
}

export function resolvePaseoHome(env: NodeJS.ProcessEnv = process.env): string {
  const configured = env.PASEO_HOME?.trim();
  if (configured) return configured;
  return join(homedir(), ".paseo");
}

export function defaultJournalPath(env: NodeJS.ProcessEnv = process.env): string {
  return join(resolvePaseoHome(env), "plugin-data", PLUGIN_ID, "journal.json");
}

export async function writeFileAtomic0600(
  targetPath: string,
  content: string,
): Promise<void> {
  const dir = dirname(targetPath);
  await fs.mkdir(dir, { recursive: true, mode: 0o700 });
  try {
    await fs.chmod(dir, 0o700);
  } catch {
  }
  const suffix = randomBytes(8).toString("hex");
  const tempPath = join(dir, `.${process.pid}.${suffix}.tmp`);
  const handle = await fs.open(tempPath, "w", 0o600);
  try {
    await handle.writeFile(content, { encoding: "utf8" });
    await handle.sync();
  } catch (error) {
    await handle.close().catch(() => undefined);
    await fs.unlink(tempPath).catch(() => undefined);
    throw error;
  }
  await handle.close();
  await fs.chmod(tempPath, 0o600);
  await fs.rename(tempPath, targetPath);
}

export class AuthJournal {
  private readonly filePath: string;
  private data: JournalFileSchema = { version: 1, records: {} };
  private writeChain: Promise<void> = Promise.resolve();
  private readonly selfWriteHashes = new Map<string, string>();

  constructor(filePath: string = defaultJournalPath()) {
    this.filePath = filePath;
  }

  get path(): string {
    return this.filePath;
  }

  async load(): Promise<void> {
    try {
      const raw = await fs.readFile(this.filePath, "utf8");
      const parsed = JSON.parse(raw) as unknown;
      if (
        parsed &&
        typeof parsed === "object" &&
        !Array.isArray(parsed) &&
        (parsed as { version?: unknown }).version === 1 &&
        typeof (parsed as { records?: unknown }).records === "object" &&
        (parsed as { records?: unknown }).records !== null
      ) {
        this.data = parsed as JournalFileSchema;
      }
    } catch (error) {
      const code = (error as NodeJS.ErrnoException | null)?.code;
      if (code === "ENOENT") {
        this.data = { version: 1, records: {} };
        return;
      }
      throw new Error(`Failed to load journal: ${redactError(error)}`);
    }
  }

  private persist(): Promise<void> {
    const serialized = JSON.stringify(this.data, null, 2);
    const next = this.writeChain.then(() =>
      writeFileAtomic0600(this.filePath, serialized),
    );
    this.writeChain = next.catch(() => undefined);
    return next;
  }

  getLastSyncAtMs(): number | undefined {
    return this.data.lastSyncAtMs;
  }

  async setLastSyncAtMs(timestampMs: number): Promise<void> {
    this.data.lastSyncAtMs = timestampMs;
    await this.persist();
  }

  getEntry(provider: string, slot: string): JournalSlotEntry | undefined {
    const entry = this.data.records[slotKey(provider, slot)];
    return entry ? structuredClone(entry) : undefined;
  }

  getEnvelope(provider: string, slot: string): AuthRecordEnvelope | undefined {
    const entry = this.data.records[slotKey(provider, slot)];
    return entry ? structuredClone(entry.envelope) : undefined;
  }

  getMeta(provider: string, slot: string): AuthRecordMeta | undefined {
    const entry = this.data.records[slotKey(provider, slot)];
    return entry ? structuredClone(entry.envelope.meta) : undefined;
  }

  listEntries(): JournalSlotEntry[] {
    return Object.values(this.data.records).map((entry) => structuredClone(entry));
  }

  listMetas(): AuthRecordMeta[] {
    return Object.values(this.data.records).map((entry) =>
      structuredClone(entry.envelope.meta),
    );
  }

  listEntriesForProvider(provider: string): JournalSlotEntry[] {
    return Object.values(this.data.records)
      .filter((entry) => entry.envelope.meta.provider === provider)
      .map((entry) => structuredClone(entry));
  }

  getGroupFingerprint(provider: string): string | undefined {
    for (const entry of Object.values(this.data.records)) {
      if (entry.envelope.meta.provider !== provider) continue;
      if (entry.groupAccountFingerprint) return entry.groupAccountFingerprint;
      if (entry.envelope.meta.accountFingerprint) {
        return entry.envelope.meta.accountFingerprint;
      }
    }
    return undefined;
  }

  recordSelfWriteHash(provider: string, slot: string, payloadHash: string): void {
    this.selfWriteHashes.set(slotKey(provider, slot), payloadHash);
  }

  isSelfWriteHash(provider: string, slot: string, payloadHash: string): boolean {
    return this.selfWriteHashes.get(slotKey(provider, slot)) === payloadHash;
  }

  async putEnvelope(
    envelope: AuthRecordEnvelope,
    options?: {
      lastSyncAtMs?: number;
      clearErrors?: boolean;
      groupAccountFingerprint?: string;
    },
  ): Promise<void> {
    const key = slotKey(envelope.meta.provider, envelope.meta.slot);
    const existing = this.data.records[key];
    const clearErrors = options?.clearErrors ?? true;
    this.data.records[key] = {
      envelope: structuredClone(envelope),
      lastSyncAtMs: options?.lastSyncAtMs ?? existing?.lastSyncAtMs,
      reauthRequired: clearErrors ? false : existing?.reauthRequired,
      accountMismatch: clearErrors ? false : existing?.accountMismatch,
      lastError: clearErrors ? undefined : existing?.lastError,
      groupAccountFingerprint:
        options?.groupAccountFingerprint ??
        (envelope.meta.accountFingerprint || existing?.groupAccountFingerprint),
    };
    await this.persist();
  }

  async advanceMetaOnly(
    meta: AuthRecordMeta,
    lastSyncAtMs?: number,
  ): Promise<boolean> {
    const key = slotKey(meta.provider, meta.slot);
    const existing = this.data.records[key];
    if (!existing) return false;
    this.data.records[key] = {
      ...existing,
      envelope: {
        meta: structuredClone(meta),
        payload: existing.envelope.payload,
      },
      lastSyncAtMs: lastSyncAtMs ?? existing.lastSyncAtMs,
      reauthRequired: false,
      lastError: undefined,
    };
    await this.persist();
    return true;
  }

  async markReauthRequired(
    provider: string,
    slot: string,
    message: string,
  ): Promise<void> {
    const key = slotKey(provider, slot);
    const existing = this.data.records[key];
    if (!existing) return;
    this.data.records[key] = {
      ...existing,
      reauthRequired: true,
      lastError: redactError(message),
    };
    await this.persist();
  }

  async markAccountMismatch(
    provider: string,
    slot: string,
    message: string,
  ): Promise<void> {
    const key = slotKey(provider, slot);
    const existing = this.data.records[key];
    if (!existing) return;
    this.data.records[key] = {
      ...existing,
      accountMismatch: true,
      lastError: redactError(message),
    };
    await this.persist();
  }

  async markError(
    provider: string,
    slot: string,
    error: unknown,
  ): Promise<void> {
    const key = slotKey(provider, slot);
    const existing = this.data.records[key];
    if (!existing) return;
    this.data.records[key] = {
      ...existing,
      lastError: redactError(error),
    };
    await this.persist();
  }

  async flush(): Promise<void> {
    await this.writeChain;
  }
}
