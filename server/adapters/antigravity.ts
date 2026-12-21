import { existsSync, promises as fs } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import type { AuthRecordEnvelope } from "../../shared/types";
import { writeFileAtomic0600 } from "../journal";
import { hashAccountFingerprint, hashPayload } from "../redact";
import { InvalidGrantError, type ProviderAuthAdapter } from "./interface";
import {
  type CommandRunner,
  defaultCommandRunner,
  readLinuxSecretTool,
  readMacosKeychain,
  watchPathsAndPoll,
  writeLinuxSecretTool,
  writeMacosKeychain,
} from "./store-utils";

const KEYRING_SERVICE = "gemini";
const KEYRING_ACCOUNT = "antigravity";
const GO_KEYRING_PREFIX = "go-keyring-base64:";

export interface AntigravityAdapterOptions {
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  homeDir?: string;
  originServerId?: () => string;
  runner?: CommandRunner;
  agyBinary?: string;
  now?: () => number;
}

export function resolveAntigravityCachePath(
  env: NodeJS.ProcessEnv,
  homeDir: string,
): string {
  const base =
    env.ANTIGRAVITY_HOME?.trim() || join(homeDir, ".gemini", "antigravity-cli");
  return join(base, "cache", "antigravity-oauth-token");
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function encodeGoKeyringPayload(data: Record<string, unknown>): string {
  return `${GO_KEYRING_PREFIX}${Buffer.from(JSON.stringify(data), "utf8").toString("base64")}`;
}

export function decodeAntigravityRaw(raw: string): Record<string, unknown> | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const jsonText = trimmed.startsWith(GO_KEYRING_PREFIX)
    ? Buffer.from(trimmed.slice(GO_KEYRING_PREFIX.length), "base64").toString("utf8")
    : trimmed;
  try {
    const parsed = JSON.parse(jsonText) as unknown;
    if (!isPlainObject(parsed)) return null;
    const token = parsed.token;
    if (!isPlainObject(token) || typeof token.access_token !== "string" || !token.access_token) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

function parseAntigravityExpiryMs(data: Record<string, unknown>): number | undefined {
  const token = isPlainObject(data.token) ? data.token : null;
  if (!token) return undefined;
  if (typeof token.expiry === "string" && token.expiry.trim()) {
    const parsed = Date.parse(token.expiry);
    if (Number.isFinite(parsed)) return parsed;
  }
  if (typeof token.expiry === "number" && Number.isFinite(token.expiry)) {
    return token.expiry;
  }
  return undefined;
}

export class AntigravityAuthAdapter implements ProviderAuthAdapter {
  readonly providerId = "antigravity";
  private readonly platform: NodeJS.Platform;
  private readonly env: NodeJS.ProcessEnv;
  private readonly homeDir: string;
  private readonly originServerId: () => string;
  private readonly runner: CommandRunner;
  private readonly agyBinary: string;
  private readonly now: () => number;

  constructor(options: AntigravityAdapterOptions = {}) {
    this.platform = options.platform ?? process.platform;
    this.env = options.env ?? process.env;
    this.homeDir = options.homeDir ?? homedir();
    this.originServerId = options.originServerId ?? (() => "local");
    this.runner = options.runner ?? defaultCommandRunner;
    this.agyBinary = options.agyBinary ?? "agy";
    this.now = options.now ?? (() => Date.now());
  }

  isSuppressed(_env: NodeJS.ProcessEnv): boolean {
    return false;
  }

  get fallbackFilePath(): string {
    return resolveAntigravityCachePath(this.env, this.homeDir);
  }

  private async readKeyring(account: string): Promise<string | null> {
    if (this.platform === "darwin") {
      return readMacosKeychain(this.runner, KEYRING_SERVICE, account, { expectStructured: true });
    }
    if (this.platform === "linux") {
      return readLinuxSecretTool(this.runner, { service: KEYRING_SERVICE, username: account });
    }
    return null;
  }

  private async resolveStore() {
    const account = "antigravity-unified";
    const file = this.fallbackFilePath + "-unified";
    const raw = await this.readKeyring(account);
    if (raw || existsSync(file)) return { account, file, raw };
    return { account: KEYRING_ACCOUNT, file: this.fallbackFilePath, raw: await this.readKeyring(KEYRING_ACCOUNT) };
  }

  private async readStoredObject(): Promise<Record<string, unknown> | null> {
    const { raw, file } = await this.resolveStore();
    if (raw) return decodeAntigravityRaw(raw);
    try {
      return decodeAntigravityRaw(await fs.readFile(file, "utf8"));
    } catch (error) {
      if (error instanceof Error && "code" in error && error.code === "ENOENT") return null;
      throw error;
    }
  }

  async readAll(): Promise<AuthRecordEnvelope[]> {
    const data = await this.readStoredObject();
    if (!data) return [];

    const token = data.token as Record<string, unknown>;
    const email =
      typeof data.id_token_email === "string" ? data.id_token_email : "";
    const expiresAtMs = parseAntigravityExpiryMs(data);
    const hasRefreshToken =
      typeof token.refresh_token === "string" && token.refresh_token.length > 0;
    const payload = structuredClone(data);

    return [
      {
        meta: {
          provider: this.providerId,
          slot: "default",
          kind: "oauth",
          generation: 1,
          updatedAtMs: this.now(),
          ...(expiresAtMs !== undefined ? { expiresAtMs } : {}),
          hasRefreshToken,
          originServerId: this.originServerId(),
          accountFingerprint: email ? hashAccountFingerprint(email) : "",
          payloadHash: hashPayload(payload),
          source: "import",
        },
        payload,
      },
    ];
  }

  async writeSlot(envelope: AuthRecordEnvelope): Promise<void> {
    if (envelope.meta.slot !== "default") {
      throw new Error(`Unsupported Antigravity slot: ${envelope.meta.slot}`);
    }
    const token = isPlainObject(envelope.payload.token)
      ? envelope.payload.token
      : null;
    if (!token || typeof token.access_token !== "string" || !token.access_token) {
      throw new Error("Invalid Antigravity payload: missing token.access_token");
    }

    const { account, file } = await this.resolveStore();
    const encodedKeyring = encodeGoKeyringPayload(envelope.payload);
    if (this.platform === "darwin") {
      await writeMacosKeychain(
        this.runner,
        KEYRING_SERVICE,
        account,
        encodedKeyring,
      );
      if (existsSync(file)) {
        await writeFileAtomic0600(
          file,
          JSON.stringify(envelope.payload, null, 2),
        );
      }
      return;
    }

    if (this.platform === "linux") {
      const storedInKeyring = await writeLinuxSecretTool(
        this.runner,
        "Antigravity OAuth Token",
        { service: KEYRING_SERVICE, username: account },
        encodedKeyring,
      );
      if (storedInKeyring) {
        if (existsSync(file)) {
          await writeFileAtomic0600(
            file,
            JSON.stringify(envelope.payload, null, 2),
          );
        }
        return;
      }
    }

    await writeFileAtomic0600(
      file,
      JSON.stringify(envelope.payload, null, 2),
    );
  }

  async refreshSlot(
    envelope: AuthRecordEnvelope,
  ): Promise<AuthRecordEnvelope | null> {
    const res = await this.runner(this.agyBinary, ["models"], {
      timeoutMs: 20_000,
    });
    const combinedOutput = `${res.stdout}\n${res.stderr}`.toLowerCase();
    if (
      res.exitCode !== 0 &&
      (combinedOutput.includes("invalid_grant") ||
        combinedOutput.includes("token has been expired or revoked") ||
        combinedOutput.includes("not authenticated"))
    ) {
      throw new InvalidGrantError(
        this.providerId,
        envelope.meta.slot,
        "Antigravity CLI reported expired or revoked credentials",
      );
    }

    const reread = await this.readAll();
    const updated = reread[0];
    if (!updated) return null;

    if (
      updated.meta.payloadHash === envelope.meta.payloadHash &&
      updated.meta.expiresAtMs === envelope.meta.expiresAtMs
    ) {
      return null;
    }

    return {
      meta: {
        ...updated.meta,
        generation: envelope.meta.generation + 1,
        updatedAtMs: this.now(),
        originServerId: this.originServerId(),
        source: "refresh",
      },
      payload: updated.payload,
    };
  }

  watch(onChange: () => void, pollIntervalMs: number): () => void {
    return watchPathsAndPoll(
      [this.fallbackFilePath, this.fallbackFilePath + "-unified"],
      onChange,
      pollIntervalMs,
      this.platform === "darwin" || this.platform === "linux",
    );
  }
}
