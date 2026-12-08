import { promises as fs } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import type { AuthRecordEnvelope } from "../../shared/types";
import { writeFileAtomic0600 } from "../journal";
import { hashAccountFingerprint, hashPayload } from "../redact";
import type { ProviderAuthAdapter } from "./interface";
import {
  type CommandRunner,
  defaultCommandRunner,
  readLinuxSecretTool,
  readMacosKeychain,
  watchPathsAndPoll,
  writeLinuxSecretTool,
  writeMacosKeychain,
} from "./store-utils";

const VIBE_API_KEY_SERVICE = "ai.mistral.vibe";
const VIBE_API_KEY_ACCOUNT = "MISTRAL_API_KEY";
const VIBE_OIDC_SERVICE = "ai.mistral.vibe.oidc";
const VIBE_OIDC_ACCOUNT = "cli-oidc:v1:tokens";

export interface MistralVibeAdapterOptions {
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  homeDir?: string;
  originServerId?: () => string;
  runner?: CommandRunner;
  now?: () => number;
}

export function resolveVibeHome(
  env: NodeJS.ProcessEnv,
  homeDir: string,
): string {
  return env.VIBE_HOME?.trim() || join(homeDir, ".vibe");
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function parseEnvLineValue(content: string, key: string): string | null {
  const lines = content.split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const withoutExport = trimmed.startsWith("export ")
      ? trimmed.slice(7).trim()
      : trimmed;
    const eqIndex = withoutExport.indexOf("=");
    if (eqIndex <= 0) continue;
    const name = withoutExport.slice(0, eqIndex).trim();
    if (name !== key) continue;
    let value = withoutExport.slice(eqIndex + 1).trim();
    if (
      (value.startsWith("\"") && value.endsWith("\"") && value.length >= 2) ||
      (value.startsWith("'") && value.endsWith("'") && value.length >= 2)
    ) {
      value = value.slice(1, -1);
    }
    return value || null;
  }
  return null;
}

export function upsertEnvFileLine(
  existingContent: string,
  key: string,
  value: string,
): string {
  const needsQuotes = /[\s#"']/.test(value);
  const formattedValue = needsQuotes
    ? `"${value.replaceAll("\\", "\\\\").replaceAll("\"", "\\\"")}"`
    : value;
  const replacement = `${key}=${formattedValue}`;

  if (!existingContent) {
    return `${replacement}\n`;
  }

  const lines = existingContent.split(/\r?\n/);
  const hasTrailingNewline = existingContent.endsWith("\n");
  if (hasTrailingNewline && lines.length > 0 && lines[lines.length - 1] === "") {
    lines.pop();
  }

  let replaced = false;
  const nextLines = lines.map((line) => {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) return line;
    const withoutExport = trimmed.startsWith("export ")
      ? trimmed.slice(7).trim()
      : trimmed;
    const eqIndex = withoutExport.indexOf("=");
    if (eqIndex <= 0) return line;
    const name = withoutExport.slice(0, eqIndex).trim();
    if (name !== key) return line;
    replaced = true;
    return trimmed.startsWith("export ") ? `export ${replacement}` : replacement;
  });

  if (!replaced) {
    nextLines.push(replacement);
  }
  return `${nextLines.join("\n")}\n`;
}

function parseOidcExpiryMs(data: Record<string, unknown>): number | undefined {
  const numeric = data.expires_at ?? data.expiresAt ?? data.expiry;
  if (typeof numeric === "number" && Number.isFinite(numeric)) {
    return numeric < 1e12 ? numeric * 1000 : numeric;
  }
  if (typeof numeric === "string" && numeric.trim()) {
    const parsed = Date.parse(numeric);
    if (Number.isFinite(parsed)) return parsed;
  }
  return undefined;
}

function extractOidcFingerprint(data: Record<string, unknown>): string {
  const candidate =
    (typeof data.email === "string" && data.email) ||
    (typeof data.sub === "string" && data.sub) ||
    "";
  return candidate ? hashAccountFingerprint(candidate) : "";
}

export class MistralVibeAuthAdapter implements ProviderAuthAdapter {
  readonly providerId = "mistral-vibe";
  private readonly platform: NodeJS.Platform;
  private readonly env: NodeJS.ProcessEnv;
  private readonly homeDir: string;
  private readonly originServerId: () => string;
  private readonly runner: CommandRunner;
  private readonly now: () => number;

  constructor(options: MistralVibeAdapterOptions = {}) {
    this.platform = options.platform ?? process.platform;
    this.env = options.env ?? process.env;
    this.homeDir = options.homeDir ?? homedir();
    this.originServerId = options.originServerId ?? (() => "local");
    this.runner = options.runner ?? defaultCommandRunner;
    this.now = options.now ?? (() => Date.now());
  }

  private get vibeHome(): string {
    return resolveVibeHome(this.env, this.homeDir);
  }

  get envFilePath(): string {
    return join(this.vibeHome, ".env");
  }

  get oidcFilePath(): string {
    return join(this.vibeHome, "oidc_tokens.json");
  }

  isApiKeySuppressed(env: NodeJS.ProcessEnv = this.env): boolean {
    return typeof env.MISTRAL_API_KEY === "string" && env.MISTRAL_API_KEY.trim().length > 0;
  }

  isSuppressed(_env: NodeJS.ProcessEnv): boolean {
    return false;
  }

  private async readApiKey(): Promise<string | null> {
    if (this.isApiKeySuppressed(this.env)) {
      return null;
    }

    if (this.platform === "darwin") {
      const value = await readMacosKeychain(
        this.runner,
        VIBE_API_KEY_SERVICE,
        VIBE_API_KEY_ACCOUNT,
      );
      if (value) return value;
    } else if (this.platform === "linux") {
      const value = await readLinuxSecretTool(this.runner, {
        service: VIBE_API_KEY_SERVICE,
        username: VIBE_API_KEY_ACCOUNT,
      });
      if (value) return value;
    }

    try {
      const envContent = await fs.readFile(this.envFilePath, "utf8");
      return parseEnvLineValue(envContent, VIBE_API_KEY_ACCOUNT);
    } catch {
      return null;
    }
  }

  private async readOidc(): Promise<Record<string, unknown> | null> {
    let raw: string | null = null;
    if (this.platform === "darwin") {
      raw = await readMacosKeychain(
        this.runner,
        VIBE_OIDC_SERVICE,
        VIBE_OIDC_ACCOUNT,
        { expectStructured: true },
      );
    } else if (this.platform === "linux") {
      raw = await readLinuxSecretTool(this.runner, {
        service: VIBE_OIDC_SERVICE,
        username: VIBE_OIDC_ACCOUNT,
      });
    }

    if (!raw) {
      try {
        raw = await fs.readFile(this.oidcFilePath, "utf8");
      } catch {
        return null;
      }
    }

    try {
      const parsed = JSON.parse(raw) as unknown;
      return isPlainObject(parsed) ? parsed : null;
    } catch {
      return null;
    }
  }

  async readAll(): Promise<AuthRecordEnvelope[]> {
    const nowMs = this.now();
    const records: AuthRecordEnvelope[] = [];

    const apiKey = await this.readApiKey();
    if (apiKey) {
      const payload: Record<string, unknown> = { apiKey };
      records.push({
        meta: {
          provider: this.providerId,
          slot: "api_key",
          kind: "api_key",
          generation: 1,
          updatedAtMs: nowMs,
          hasRefreshToken: false,
          originServerId: this.originServerId(),
          accountFingerprint: "",
          payloadHash: hashPayload(payload),
          source: "import",
        },
        payload,
      });
    }

    const oidc = await this.readOidc();
    if (oidc) {
      const expiresAtMs = parseOidcExpiryMs(oidc);
      const hasRefreshToken =
        (typeof oidc.refresh_token === "string" && oidc.refresh_token.length > 0) ||
        (typeof oidc.refreshToken === "string" && oidc.refreshToken.length > 0);
      const payload = structuredClone(oidc);
      records.push({
        meta: {
          provider: this.providerId,
          slot: "oidc",
          kind: "oauth",
          generation: 1,
          updatedAtMs: nowMs,
          ...(expiresAtMs !== undefined ? { expiresAtMs } : {}),
          hasRefreshToken,
          originServerId: this.originServerId(),
          accountFingerprint: extractOidcFingerprint(oidc),
          payloadHash: hashPayload(payload),
          source: "import",
        },
        payload,
      });
    }

    return records;
  }

  async writeSlot(envelope: AuthRecordEnvelope): Promise<void> {
    if (envelope.meta.slot === "api_key") {
      if (this.isApiKeySuppressed(this.env)) {
        return;
      }
      const apiKey = envelope.payload.apiKey;
      if (typeof apiKey !== "string" || !apiKey.trim()) {
        throw new Error("Invalid Mistral Vibe api_key payload");
      }
      await this.writeApiKey(apiKey);
      return;
    }

    if (envelope.meta.slot === "oidc") {
      await this.writeOidc(envelope.payload);
      return;
    }

    throw new Error(`Unsupported Mistral Vibe slot: ${envelope.meta.slot}`);
  }

  private async writeApiKey(apiKey: string): Promise<void> {
    if (this.platform === "darwin") {
      await writeMacosKeychain(
        this.runner,
        VIBE_API_KEY_SERVICE,
        VIBE_API_KEY_ACCOUNT,
        apiKey,
      );
      return;
    }

    if (this.platform === "linux") {
      const stored = await writeLinuxSecretTool(
        this.runner,
        "Mistral Vibe API Key",
        { service: VIBE_API_KEY_SERVICE, username: VIBE_API_KEY_ACCOUNT },
        apiKey,
      );
      if (stored) return;
    }

    let existing = "";
    try {
      existing = await fs.readFile(this.envFilePath, "utf8");
    } catch {
      existing = "";
    }
    const nextContent = upsertEnvFileLine(existing, VIBE_API_KEY_ACCOUNT, apiKey);
    await writeFileAtomic0600(this.envFilePath, nextContent);
  }

  private async writeOidc(oidc: Record<string, unknown>): Promise<void> {
    const serialized = JSON.stringify(oidc, null, 2);
    if (this.platform === "darwin") {
      await writeMacosKeychain(
        this.runner,
        VIBE_OIDC_SERVICE,
        VIBE_OIDC_ACCOUNT,
        serialized,
      );
      return;
    }

    if (this.platform === "linux") {
      const stored = await writeLinuxSecretTool(
        this.runner,
        "Mistral Vibe OIDC Tokens",
        { service: VIBE_OIDC_SERVICE, username: VIBE_OIDC_ACCOUNT },
        serialized,
      );
      if (stored) return;
    }

    await writeFileAtomic0600(this.oidcFilePath, serialized);
  }

  watch(onChange: () => void, pollIntervalMs: number): () => void {
    return watchPathsAndPoll(
      [this.envFilePath, this.oidcFilePath],
      onChange,
      pollIntervalMs,
      this.platform === "darwin" || this.platform === "linux",
    );
  }
}
