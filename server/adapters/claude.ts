import { existsSync, promises as fs } from "node:fs";
import { homedir, userInfo } from "node:os";
import { join } from "node:path";
import type { AuthRecordEnvelope } from "../../shared/types";
import { writeFileAtomic0600 } from "../journal";
import { hashAccountFingerprint, hashPayload, sha256Hex } from "../redact";
import {
  InvalidGrantError,
  KeychainOverflowError,
  type ProviderAuthAdapter,
} from "./interface";
import {
  type CommandRunner,
  defaultCommandRunner,
  fetchWithTimeout,
  readMacosKeychain,
  watchPathsAndPoll,
  writeMacosKeychain,
} from "./store-utils";

const CLAUDE_KEYCHAIN_SERVICE = "Claude Code-credentials";
const CLAUDE_KEYCHAIN_ACCOUNT_PATTERN = /^[a-zA-Z0-9._-]+$/;
const CLAUDE_KEYCHAIN_FALLBACK_ACCOUNT = "claude-code-user";
const CLAUDE_TOKEN_URL = "https://platform.claude.com/v1/oauth/token";
const CLAUDE_CLIENT_ID = "9d1c250a-e61b-44d9-88ed-5944d1962f5e";
const CAS_MAX_ATTEMPTS = 3;

export interface ClaudeAdapterOptions {
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  homeDir?: string;
  originServerId?: () => string;
  runner?: CommandRunner;
  fetchFn?: typeof fetch;
  now?: () => number;
}

function hasNonEmpty(value: string | undefined): boolean {
  return typeof value === "string" && value.trim().length > 0;
}

function isTruthyEnv(value: string | undefined): boolean {
  return (
    value === "1" ||
    value?.toLowerCase() === "true" ||
    value?.toLowerCase() === "yes"
  );
}

export function isClaudeAuthSuppressed(env: NodeJS.ProcessEnv): boolean {
  if (
    hasNonEmpty(env.CLAUDE_CODE_OAUTH_TOKEN) ||
    hasNonEmpty(env.ANTHROPIC_API_KEY) ||
    hasNonEmpty(env.ANTHROPIC_AUTH_TOKEN)
  ) {
    return true;
  }
  const baseUrl = env.ANTHROPIC_BASE_URL?.trim();
  const foreignBaseUrl =
    Boolean(baseUrl) &&
    baseUrl!.replace(/\/+$/, "").toLowerCase() !== "https://api.anthropic.com";
  return (
    isTruthyEnv(env.CLAUDE_CODE_USE_BEDROCK) ||
    isTruthyEnv(env.CLAUDE_CODE_USE_VERTEX) ||
    isTruthyEnv(env.CLAUDE_CODE_USE_FOUNDRY) ||
    foreignBaseUrl
  );
}

export function resolveClaudeKeychainRoute(env: NodeJS.ProcessEnv): {
  service: string;
  account: string;
} {
  const secureStorageDir = env.CLAUDE_SECURESTORAGE_CONFIG_DIR;
  const configDir =
    secureStorageDir !== undefined ? secureStorageDir : env.CLAUDE_CONFIG_DIR;
  const suffix = configDir
    ? `-${sha256Hex(configDir.normalize("NFC")).slice(0, 8)}`
    : "";
  let username = env.USER;
  if (!username) {
    try {
      username = userInfo().username;
    } catch {
      username = "";
    }
  }
  const account = CLAUDE_KEYCHAIN_ACCOUNT_PATTERN.test(username)
    ? username
    : CLAUDE_KEYCHAIN_FALLBACK_ACCOUNT;
  return {
    service: `${CLAUDE_KEYCHAIN_SERVICE}${suffix}`,
    account,
  };
}

export function resolveClaudeCredentialsPath(
  env: NodeJS.ProcessEnv,
  homeDir: string,
): string {
  const claudeDir = env.CLAUDE_CONFIG_DIR?.trim() || join(homeDir, ".claude");
  return join(claudeDir, ".credentials.json");
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function extractNonOauthFields(
  root: Record<string, unknown>,
): Record<string, unknown> {
  const rest: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(root)) {
    if (key === "claudeAiOauth") continue;
    rest[key] = value;
  }
  return rest;
}

function hasKeychainOverflow(root: Record<string, unknown>): boolean {
  return (
    "keychainOverflow" in root &&
    root.keychainOverflow !== undefined &&
    root.keychainOverflow !== null
  );
}

function extractClaudeOauthRecord(
  root: Record<string, unknown>,
): Record<string, unknown> | null {
  const oauth = root.claudeAiOauth;
  if (!isPlainObject(oauth)) return null;
  if (typeof oauth.accessToken !== "string" || oauth.accessToken.length === 0) {
    return null;
  }
  return { ...oauth };
}

function computeClaudeFingerprint(oauth: Record<string, unknown>): string {
  const candidate =
    (typeof oauth.email === "string" && oauth.email) ||
    (typeof oauth.accountUuid === "string" && oauth.accountUuid) ||
    (typeof oauth.organizationUuid === "string" && oauth.organizationUuid) ||
    "";
  return candidate ? hashAccountFingerprint(candidate) : "";
}

export class ClaudeAuthAdapter implements ProviderAuthAdapter {
  readonly providerId = "claude";
  private readonly platform: NodeJS.Platform;
  private readonly env: NodeJS.ProcessEnv;
  private readonly homeDir: string;
  private readonly originServerId: () => string;
  private readonly runner: CommandRunner;
  private readonly fetchFn: typeof fetch;
  private readonly now: () => number;

  constructor(options: ClaudeAdapterOptions = {}) {
    this.platform = options.platform ?? process.platform;
    this.env = options.env ?? process.env;
    this.homeDir = options.homeDir ?? homedir();
    this.originServerId = options.originServerId ?? (() => "local");
    this.runner = options.runner ?? defaultCommandRunner;
    this.fetchFn = options.fetchFn ?? fetch;
    this.now = options.now ?? (() => Date.now());
  }

  isSuppressed(env: NodeJS.ProcessEnv): boolean {
    return isClaudeAuthSuppressed(env);
  }

  private get credentialsFilePath(): string {
    return resolveClaudeCredentialsPath(this.env, this.homeDir);
  }

  private get keychainRoute(): { service: string; account: string } {
    return resolveClaudeKeychainRoute(this.env);
  }

  private async readKeychainRoot(): Promise<Record<string, unknown> | null> {
    const route = this.keychainRoute;
    const raw = await readMacosKeychain(this.runner, route.service, route.account, {
      fallbackWithoutAccount: true,
      expectStructured: true,
    });
    if (!raw) return null;
    try {
      const parsed = JSON.parse(raw) as unknown;
      return isPlainObject(parsed) ? parsed : null;
    } catch {
      return null;
    }
  }

  private async readFileRoot(): Promise<Record<string, unknown> | null> {
    try {
      const raw = await fs.readFile(this.credentialsFilePath, "utf8");
      const parsed = JSON.parse(raw) as unknown;
      return isPlainObject(parsed) ? parsed : null;
    } catch {
      return null;
    }
  }

  async readAll(): Promise<AuthRecordEnvelope[]> {
    if (this.isSuppressed(this.env)) {
      return [];
    }

    let root: Record<string, unknown> | null = null;
    if (this.platform === "darwin") {
      root = await this.readKeychainRoot();
    }
    if (!root) {
      root = await this.readFileRoot();
    }
    if (!root) return [];

    const oauth = extractClaudeOauthRecord(root);
    if (!oauth) return [];

    const payload: Record<string, unknown> = { claudeAiOauth: oauth };
    const expiresAtMs =
      typeof oauth.expiresAt === "number" && Number.isFinite(oauth.expiresAt)
        ? oauth.expiresAt
        : undefined;
    const hasRefreshToken =
      typeof oauth.refreshToken === "string" && oauth.refreshToken.length > 0;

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
          accountFingerprint: computeClaudeFingerprint(oauth),
          payloadHash: hashPayload(payload),
          source: "import",
        },
        payload,
      },
    ];
  }

  async writeSlot(envelope: AuthRecordEnvelope): Promise<void> {
    if (this.isSuppressed(this.env)) {
      return;
    }
    if (envelope.meta.slot !== "default") {
      throw new Error(`Unsupported Claude slot: ${envelope.meta.slot}`);
    }
    const incomingOauth = extractClaudeOauthRecord(envelope.payload);
    if (!incomingOauth) {
      throw new Error("Invalid Claude OAuth payload: missing claudeAiOauth.accessToken");
    }

    if (this.platform === "darwin") {
      const existingKeychain = await this.readKeychainRoot();
      const useFileOnly =
        existingKeychain === null && existsSync(this.credentialsFilePath);
      if (!useFileOnly) {
        await this.writeMacosKeychainWithCas(incomingOauth, existingKeychain);
        return;
      }
    }

    await this.writeCredentialsFile(incomingOauth);
  }

  private async writeMacosKeychainWithCas(
    incomingOauth: Record<string, unknown>,
    initialSnapshot: Record<string, unknown> | null,
  ): Promise<void> {
    const route = this.keychainRoute;
    for (let attempt = 1; attempt <= CAS_MAX_ATTEMPTS; attempt += 1) {
      const before =
        attempt === 1 && initialSnapshot !== null
          ? initialSnapshot
          : ((await this.readKeychainRoot()) ?? {});
      if (hasKeychainOverflow(before)) {
        throw new KeychainOverflowError(
          this.providerId,
          "Claude Keychain entry contains keychainOverflow; write aborted to protect split overflow entries",
        );
      }
      const beforeRest = extractNonOauthFields(before);
      const beforeRestHash = hashPayload(beforeRest);
      const merged: Record<string, unknown> = {
        ...beforeRest,
        claudeAiOauth: incomingOauth,
      };
      const serialized = JSON.stringify(merged);

      const check = (await this.readKeychainRoot()) ?? {};
      if (hasKeychainOverflow(check)) {
        throw new KeychainOverflowError(
          this.providerId,
          "Claude Keychain entry contains keychainOverflow; write aborted to protect split overflow entries",
        );
      }
      const checkRestHash = hashPayload(extractNonOauthFields(check));
      if (checkRestHash !== beforeRestHash) {
        if (attempt === CAS_MAX_ATTEMPTS) {
          throw new Error(
            "Claude Keychain non-claudeAiOauth fields changed concurrently after 3 CAS attempts",
          );
        }
        continue;
      }

      await writeMacosKeychain(this.runner, route.service, route.account, serialized);
      return;
    }
  }

  private async writeCredentialsFile(
    incomingOauth: Record<string, unknown>,
  ): Promise<void> {
    const existing = (await this.readFileRoot()) ?? {};
    const merged: Record<string, unknown> = {
      ...extractNonOauthFields(existing),
      claudeAiOauth: incomingOauth,
    };
    await writeFileAtomic0600(
      this.credentialsFilePath,
      JSON.stringify(merged, null, 2),
    );
  }

  async refreshSlot(
    envelope: AuthRecordEnvelope,
  ): Promise<AuthRecordEnvelope | null> {
    const oauth = extractClaudeOauthRecord(envelope.payload);
    if (!oauth) return null;
    const refreshToken = oauth.refreshToken;
    if (typeof refreshToken !== "string" || refreshToken.length === 0) {
      return null;
    }

    const response = await fetchWithTimeout(
      this.fetchFn,
      CLAUDE_TOKEN_URL,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: JSON.stringify({
          grant_type: "refresh_token",
          client_id: CLAUDE_CLIENT_ID,
          refresh_token: refreshToken,
        }),
      },
      30_000,
    );

    const rawText = await response.text();
    let body: Record<string, unknown> = {};
    try {
      const parsed = JSON.parse(rawText) as unknown;
      if (isPlainObject(parsed)) body = parsed;
    } catch {
    }

    if (!response.ok) {
      const oauthError =
        typeof body.error === "string" ? body.error.toLowerCase() : "";
      if (
        oauthError === "invalid_grant" ||
        rawText.toLowerCase().includes("invalid_grant")
      ) {
        throw new InvalidGrantError(
          this.providerId,
          envelope.meta.slot,
          `Claude OAuth refresh returned invalid_grant (HTTP ${response.status})`,
        );
      }
      throw new Error(`Claude OAuth refresh failed (HTTP ${response.status})`);
    }

    const accessToken = body.access_token;
    const nextRefreshToken =
      typeof body.refresh_token === "string" && body.refresh_token.length > 0
        ? body.refresh_token
        : refreshToken;
    const expiresIn = body.expires_in;
    if (
      typeof accessToken !== "string" ||
      accessToken.length === 0 ||
      typeof expiresIn !== "number" ||
      !Number.isFinite(expiresIn)
    ) {
      throw new Error("Claude OAuth refresh response missing access_token or expires_in");
    }

    const nowMs = this.now();
    const expiresAt = nowMs + expiresIn * 1000;
    const updatedOauth: Record<string, unknown> = {
      ...oauth,
      accessToken,
      refreshToken: nextRefreshToken,
      expiresAt,
    };
    const payload: Record<string, unknown> = { claudeAiOauth: updatedOauth };

    return {
      meta: {
        provider: this.providerId,
        slot: envelope.meta.slot,
        kind: "oauth",
        generation: envelope.meta.generation + 1,
        updatedAtMs: nowMs,
        expiresAtMs: expiresAt,
        hasRefreshToken: nextRefreshToken.length > 0,
        originServerId: this.originServerId(),
        accountFingerprint:
          computeClaudeFingerprint(updatedOauth) || envelope.meta.accountFingerprint,
        payloadHash: hashPayload(payload),
        source: "refresh",
      },
      payload,
    };
  }

  watch(onChange: () => void, pollIntervalMs: number): () => void {
    return watchPathsAndPoll(
      [this.credentialsFilePath],
      onChange,
      pollIntervalMs,
      this.platform === "darwin",
    );
  }
}
