import { existsSync, promises as fs } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import lockfile from "proper-lockfile";
import type { AuthRecordEnvelope } from "../../shared/types";
import { writeFileAtomic0600 } from "../journal";
import { hashAccountFingerprint, hashPayload } from "../redact";
import { InvalidGrantError, type ProviderAuthAdapter } from "./interface";
import { fetchWithTimeout, watchPathsAndPoll } from "./store-utils";

const ENV_VAR_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const ENV_VAR_PREFIX_RE = /^[A-Za-z_][A-Za-z0-9_]*/;
const BARE_ENV_REF_RE = /^[A-Z][A-Z0-9_]{2,}$/;

const ANTHROPIC_CLIENT_ID = "9d1c250a-e61b-44d9-88ed-5944d1962f5e";
const ANTHROPIC_TOKEN_URL = "https://platform.claude.com/v1/oauth/token";
const OPENAI_CHATGPT_TOKEN_URL = "https://auth.openai.com/api/accounts/oauth/token";
const OPENAI_CHATGPT_RESOURCE = "https://api.openai.com/v1";
const OPENAI_CODEX_CLIENT_ID = "app_EMoamEEZ73f0CkXaXp7hrann";
const OPENAI_CODEX_TOKEN_URL = "https://auth.openai.com/oauth/token";
const KIMI_CLIENT_ID = "17e5f671-d194-4dfb-9706-5516cb48c098";
const KIMI_DEFAULT_OAUTH_HOST = "https://auth.kimi.com";
const XAI_CLIENT_ID = "b1a00492-073a-47ea-816f-4c329264a828";
const XAI_TOKEN_URL = "https://auth.x.ai/oauth2/token";

const COPILOT_HEADERS = {
  "User-Agent": "GitHubCopilotChat/0.35.0",
  "Editor-Version": "vscode/1.107.0",
  "Editor-Plugin-Version": "copilot-chat/0.35.0",
  "Copilot-Integration-Id": "vscode-chat",
};

export interface PiAdapterOptions {
  env?: NodeJS.ProcessEnv;
  homeDir?: string;
  originServerId?: () => string;
  getSyncPiEnvRefs?: () => boolean;
  fetchFn?: typeof fetch;
  now?: () => number;
}

export function resolvePiAuthPath(
  env: NodeJS.ProcessEnv,
  homeDir: string,
): string {
  const agentDir = env.PI_CODING_AGENT_DIR?.trim() || join(homeDir, ".pi", "agent");
  return join(agentDir, "auth.json");
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function stripBom(raw: string): string {
  return raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw;
}

export function isPiCommandValue(value: string): boolean {
  return value.startsWith("!");
}

export function hasPiTemplateEnvRef(value: string): boolean {
  let index = 0;
  while (index < value.length) {
    const dollarIndex = value.indexOf("$", index);
    if (dollarIndex < 0) return false;
    const nextChar = value[dollarIndex + 1];
    if (nextChar === "$" || nextChar === "!") {
      index = dollarIndex + 2;
      continue;
    }
    if (nextChar === "{") {
      const endIndex = value.indexOf("}", dollarIndex + 2);
      if (endIndex > dollarIndex + 2) {
        const name = value.slice(dollarIndex + 2, endIndex);
        if (ENV_VAR_NAME_RE.test(name)) {
          return true;
        }
        index = endIndex + 1;
        continue;
      }
      index = dollarIndex + 1;
      continue;
    }
    const match = value.slice(dollarIndex + 1).match(ENV_VAR_PREFIX_RE);
    if (match) {
      return true;
    }
    index = dollarIndex + 1;
  }
  return false;
}

export function isPiEnvReference(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return false;
  return hasPiTemplateEnvRef(trimmed) || BARE_ENV_REF_RE.test(trimmed);
}

export type ValidatedPiCredential =
  | ({
      type: "api_key";
      key?: string;
      env?: Record<string, string>;
    } & Record<string, unknown>)
  | ({
      type: "oauth";
      access: string;
      refresh: string;
      expires: number;
    } & Record<string, unknown>);

export function validatePiCredential(
  value: unknown,
): ValidatedPiCredential | null {
  if (!isPlainObject(value)) return null;
  if (value.type === "api_key") {
    const validKey = value.key === undefined || typeof value.key === "string";
    const validEnv =
      value.env === undefined ||
      (isPlainObject(value.env) &&
        Object.values(value.env).every((entry) => typeof entry === "string"));
    if (!validKey || !validEnv) return null;
    return value as ValidatedPiCredential;
  }
  if (
    value.type === "oauth" &&
    typeof value.access === "string" &&
    typeof value.refresh === "string" &&
    typeof value.expires === "number" &&
    Number.isFinite(value.expires)
  ) {
    return value as ValidatedPiCredential;
  }
  return null;
}

function decodeJwtPayload(token: string): Record<string, unknown> | null {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  try {
    const normalized = parts[1].replaceAll("-", "+").replaceAll("_", "/");
    const decoded = Buffer.from(normalized, "base64").toString("utf8");
    const parsed = JSON.parse(decoded) as unknown;
    return isPlainObject(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function extractPiFingerprint(credential: ValidatedPiCredential): string {
  if (credential.type === "oauth") {
    if (typeof credential.accountId === "string" && credential.accountId) {
      return hashAccountFingerprint(credential.accountId);
    }
    if (typeof credential.email === "string" && credential.email) {
      return hashAccountFingerprint(credential.email);
    }
    const jwt = decodeJwtPayload(credential.access);
    if (jwt) {
      const email = typeof jwt.email === "string" ? jwt.email : "";
      const sub = typeof jwt.sub === "string" ? jwt.sub : "";
      if (email) return hashAccountFingerprint(email);
      if (sub) return hashAccountFingerprint(sub);
    }
  }
  return "";
}

function normalizeEnterpriseDomain(input: unknown): string | undefined {
  if (typeof input !== "string" || !input.trim()) return undefined;
  const trimmed = input.trim();
  try {
    const url = trimmed.includes("://")
      ? new URL(trimmed)
      : new URL(`https://${trimmed}`);
    return url.hostname;
  } catch {
    return undefined;
  }
}

export class PiAuthAdapter implements ProviderAuthAdapter {
  readonly providerId = "pi";
  private readonly env: NodeJS.ProcessEnv;
  private readonly homeDir: string;
  private readonly originServerId: () => string;
  private readonly getSyncPiEnvRefs: () => boolean;
  private readonly fetchFn: typeof fetch;
  private readonly now: () => number;

  constructor(options: PiAdapterOptions = {}) {
    this.env = options.env ?? process.env;
    this.homeDir = options.homeDir ?? homedir();
    this.originServerId = options.originServerId ?? (() => "local");
    this.getSyncPiEnvRefs = options.getSyncPiEnvRefs ?? (() => false);
    this.fetchFn = options.fetchFn ?? fetch;
    this.now = options.now ?? (() => Date.now());
  }

  isSuppressed(_env: NodeJS.ProcessEnv): boolean {
    return false;
  }

  get authFilePath(): string {
    return resolvePiAuthPath(this.env, this.homeDir);
  }

  private checkApiKeyAllowed(
    credential: Extract<ValidatedPiCredential, { type: "api_key" }>,
    mode: "read" | "write",
  ): boolean {
    if (typeof credential.key === "string") {
      if (isPiCommandValue(credential.key)) {
        if (mode === "write") {
          throw new Error("Refusing to write Pi api_key containing executable !command");
        }
        return false;
      }
      if (isPiEnvReference(credential.key) && !this.getSyncPiEnvRefs()) {
        if (mode === "write") {
          throw new Error(
            "Refusing to write Pi api_key environment variable reference while syncPiEnvRefs is disabled",
          );
        }
        return false;
      }
      if (credential.key.length === 0) {
        return false;
      }
      return true;
    }

    if (credential.env && Object.keys(credential.env).length > 0) {
      if (!this.getSyncPiEnvRefs()) {
        if (mode === "write") {
          throw new Error(
            "Refusing to write Pi api_key env-only reference while syncPiEnvRefs is disabled",
          );
        }
        return false;
      }
      return true;
    }

    return false;
  }

  async readAll(): Promise<AuthRecordEnvelope[]> {
    let raw: string;
    try {
      raw = await fs.readFile(this.authFilePath, "utf8");
    } catch (error) {
      if ((error as NodeJS.ErrnoException | null)?.code === "ENOENT") {
        return [];
      }
      throw error;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(stripBom(raw));
    } catch {
      return [];
    }
    if (!isPlainObject(parsed)) return [];

    const nowMs = this.now();
    const results: AuthRecordEnvelope[] = [];

    for (const [slot, entry] of Object.entries(parsed)) {
      const credential = validatePiCredential(entry);
      if (!credential) continue;

      if (credential.type === "api_key") {
        if (!this.checkApiKeyAllowed(credential, "read")) continue;
        const payload = structuredClone(credential) as Record<string, unknown>;
        results.push({
          meta: {
            provider: this.providerId,
            slot,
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
        continue;
      }

      const payload = structuredClone(credential) as Record<string, unknown>;
      results.push({
        meta: {
          provider: this.providerId,
          slot,
          kind: "oauth",
          generation: 1,
          updatedAtMs: nowMs,
          expiresAtMs: credential.expires,
          hasRefreshToken: credential.refresh.length > 0 && slot !== "openrouter",
          originServerId: this.originServerId(),
          accountFingerprint: extractPiFingerprint(credential),
          payloadHash: hashPayload(payload),
          source: "import",
        },
        payload,
      });
    }

    return results;
  }

  async writeSlot(envelope: AuthRecordEnvelope): Promise<void> {
    const credential = validatePiCredential(envelope.payload);
    if (!credential) {
      throw new Error(
        `Invalid Pi credential schema for slot "${envelope.meta.slot}"`,
      );
    }
    if (credential.type === "api_key") {
      if (!this.checkApiKeyAllowed(credential, "write")) {
        throw new Error(
          `Pi api_key credential for slot "${envelope.meta.slot}" is not allowed`,
        );
      }
    }

    const targetPath = this.authFilePath;
    const parentDir = dirname(targetPath);
    await fs.mkdir(parentDir, { recursive: true, mode: 0o700 });
    if (!existsSync(targetPath)) {
      await writeFileAtomic0600(targetPath, "{}");
    }

    const release = await lockfile.lock(targetPath, {
      retries: { retries: 8, minTimeout: 25, maxTimeout: 250 },
      stale: 30_000,
    });
    try {
      let current: Record<string, unknown> = {};
      try {
        const raw = await fs.readFile(targetPath, "utf8");
        const parsed = JSON.parse(stripBom(raw)) as unknown;
        if (isPlainObject(parsed)) {
          current = parsed;
        }
      } catch (error) {
        if ((error as NodeJS.ErrnoException | null)?.code !== "ENOENT") {
          throw error;
        }
      }

      current[envelope.meta.slot] = structuredClone(credential);
      await writeFileAtomic0600(targetPath, JSON.stringify(current, null, 2));
    } finally {
      await release();
    }
  }

  async refreshSlot(
    envelope: AuthRecordEnvelope,
  ): Promise<AuthRecordEnvelope | null> {
    const credential = validatePiCredential(envelope.payload);
    if (!credential || credential.type !== "oauth") return null;
    if (!credential.refresh) return null;

    const slot = envelope.meta.slot;
    let nextCredential: ValidatedPiCredential | null = null;

    if (slot === "anthropic") {
      nextCredential = await this.refreshAnthropic(credential, slot);
    } else if (slot === "openai") {
      nextCredential = await this.refreshOpenAiChatGpt(credential, slot);
    } else if (slot === "openai-codex") {
      nextCredential = await this.refreshOpenAiCodex(credential, slot);
    } else if (slot === "github-copilot") {
      nextCredential = await this.refreshGithubCopilot(credential, slot);
    } else if (slot === "kimi-coding") {
      nextCredential = await this.refreshKimiCoding(credential, slot);
    } else if (slot === "xai") {
      nextCredential = await this.refreshXai(credential, slot);
    } else if (slot === "openrouter") {
      return null;
    } else {
      return null;
    }

    if (!nextCredential || nextCredential.type !== "oauth") {
      return null;
    }

    const nowMs = this.now();
    const payload = structuredClone(nextCredential) as Record<string, unknown>;
    return {
      meta: {
        provider: this.providerId,
        slot,
        kind: "oauth",
        generation: envelope.meta.generation + 1,
        updatedAtMs: nowMs,
        expiresAtMs: nextCredential.expires,
        hasRefreshToken: nextCredential.refresh.length > 0,
        originServerId: this.originServerId(),
        accountFingerprint:
          extractPiFingerprint(nextCredential) || envelope.meta.accountFingerprint,
        payloadHash: hashPayload(payload),
        source: "refresh",
      },
      payload,
    };
  }

  private throwOnHttpError(
    slot: string,
    status: number,
    rawBody: string,
    parsedBody: Record<string, unknown>,
  ): never {
    const oauthError =
      typeof parsedBody.error === "string"
        ? parsedBody.error.toLowerCase()
        : "";
    if (
      oauthError === "invalid_grant" ||
      rawBody.toLowerCase().includes("invalid_grant") ||
      status === 401 ||
      status === 403
    ) {
      throw new InvalidGrantError(
        this.providerId,
        slot,
        `Pi ${slot} token refresh unauthorized (HTTP ${status})`,
      );
    }
    throw new Error(`Pi ${slot} token refresh failed (HTTP ${status})`);
  }

  private async refreshAnthropic(
    credential: Extract<ValidatedPiCredential, { type: "oauth" }>,
    slot: string,
  ): Promise<ValidatedPiCredential> {
    const response = await fetchWithTimeout(
      this.fetchFn,
      ANTHROPIC_TOKEN_URL,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: JSON.stringify({
          grant_type: "refresh_token",
          client_id: ANTHROPIC_CLIENT_ID,
          refresh_token: credential.refresh,
        }),
      },
      30_000,
    );
    const rawText = await response.text();
    const body = safeParseJsonObject(rawText);
    if (!response.ok) {
      this.throwOnHttpError(slot, response.status, rawText, body);
    }
    if (
      typeof body.access_token !== "string" ||
      typeof body.expires_in !== "number"
    ) {
      throw new Error("Pi anthropic refresh response missing fields");
    }
    const refresh =
      typeof body.refresh_token === "string" && body.refresh_token.length > 0
        ? body.refresh_token
        : credential.refresh;
    return {
      ...credential,
      type: "oauth",
      access: body.access_token,
      refresh,
      expires: this.now() + body.expires_in * 1000 - 5 * 60 * 1000,
    };
  }

  private async refreshOpenAiChatGpt(
    credential: Extract<ValidatedPiCredential, { type: "oauth" }>,
    slot: string,
  ): Promise<ValidatedPiCredential> {
    const clientId = credential.clientId;
    if (typeof clientId !== "string" || !clientId.trim()) {
      throw new InvalidGrantError(
        this.providerId,
        slot,
        "Stored Pi OpenAI OAuth credential does not contain clientId",
      );
    }
    const response = await fetchWithTimeout(
      this.fetchFn,
      OPENAI_CHATGPT_TOKEN_URL,
      {
        method: "POST",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          client_id: clientId,
          refresh_token: credential.refresh,
          resource: OPENAI_CHATGPT_RESOURCE,
        }).toString(),
      },
      30_000,
    );
    const rawText = await response.text();
    const body = safeParseJsonObject(rawText);
    if (!response.ok) {
      this.throwOnHttpError(slot, response.status, rawText, body);
    }
    if (
      typeof body.access_token !== "string" ||
      typeof body.refresh_token !== "string" ||
      typeof body.expires_in !== "number"
    ) {
      throw new Error("Pi openai refresh response missing fields");
    }
    const scopes =
      typeof body.scope === "string"
        ? body.scope.trim().split(/\s+/).filter(Boolean)
        : credential.scopes;
    return {
      ...credential,
      type: "oauth",
      access: body.access_token,
      refresh: body.refresh_token,
      expires: this.now() + body.expires_in * 1000 - 3 * 60 * 1000,
      clientId,
      ...(scopes !== undefined ? { scopes } : {}),
    };
  }

  private async refreshOpenAiCodex(
    credential: Extract<ValidatedPiCredential, { type: "oauth" }>,
    slot: string,
  ): Promise<ValidatedPiCredential> {
    const response = await fetchWithTimeout(
      this.fetchFn,
      OPENAI_CODEX_TOKEN_URL,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          refresh_token: credential.refresh,
          client_id: OPENAI_CODEX_CLIENT_ID,
        }).toString(),
      },
      30_000,
    );
    const rawText = await response.text();
    const body = safeParseJsonObject(rawText);
    if (!response.ok) {
      this.throwOnHttpError(slot, response.status, rawText, body);
    }
    if (
      typeof body.access_token !== "string" ||
      typeof body.refresh_token !== "string" ||
      typeof body.expires_in !== "number"
    ) {
      throw new Error("Pi openai-codex refresh response missing fields");
    }
    const jwt = decodeJwtPayload(body.access_token);
    const authClaim = jwt?.["https://api.openai.com/auth"];
    const accountId =
      isPlainObject(authClaim) && typeof authClaim.chatgpt_account_id === "string"
        ? authClaim.chatgpt_account_id
        : credential.accountId;

    return {
      ...credential,
      type: "oauth",
      access: body.access_token,
      refresh: body.refresh_token,
      expires: this.now() + body.expires_in * 1000,
      ...(typeof accountId === "string" && accountId ? { accountId } : {}),
    };
  }

  private async refreshGithubCopilot(
    credential: Extract<ValidatedPiCredential, { type: "oauth" }>,
    slot: string,
  ): Promise<ValidatedPiCredential> {
    const enterpriseDomain = normalizeEnterpriseDomain(credential.enterpriseUrl);
    const domain = enterpriseDomain ?? "github.com";
    const response = await fetchWithTimeout(
      this.fetchFn,
      `https://api.${domain}/copilot_internal/v2/token`,
      {
        method: "GET",
        headers: {
          Accept: "application/json",
          Authorization: `Bearer ${credential.refresh}`,
          ...COPILOT_HEADERS,
        },
      },
      30_000,
    );
    const rawText = await response.text();
    const body = safeParseJsonObject(rawText);
    if (!response.ok) {
      this.throwOnHttpError(slot, response.status, rawText, body);
    }
    if (typeof body.token !== "string" || typeof body.expires_at !== "number") {
      throw new Error("Pi github-copilot refresh response missing fields");
    }
    return {
      ...credential,
      type: "oauth",
      access: body.token,
      refresh: credential.refresh,
      expires: body.expires_at * 1000 - 5 * 60 * 1000,
      ...(enterpriseDomain ? { enterpriseUrl: enterpriseDomain } : {}),
    };
  }

  private async refreshKimiCoding(
    credential: Extract<ValidatedPiCredential, { type: "oauth" }>,
    slot: string,
  ): Promise<ValidatedPiCredential> {
    const oauthHost = (
      this.env.KIMI_CODE_OAUTH_HOST ||
      this.env.KIMI_OAUTH_HOST ||
      KIMI_DEFAULT_OAUTH_HOST
    ).replace(/\/+$/, "");
    const response = await fetchWithTimeout(
      this.fetchFn,
      `${oauthHost}/api/oauth/token`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Accept: "application/json",
        },
        body: new URLSearchParams({
          client_id: KIMI_CLIENT_ID,
          grant_type: "refresh_token",
          refresh_token: credential.refresh,
        }).toString(),
      },
      30_000,
    );
    const rawText = await response.text();
    const body = safeParseJsonObject(rawText);
    if (!response.ok) {
      this.throwOnHttpError(slot, response.status, rawText, body);
    }
    if (
      typeof body.access_token !== "string" ||
      typeof body.refresh_token !== "string" ||
      typeof body.expires_in !== "number"
    ) {
      throw new Error("Pi kimi-coding refresh response missing fields");
    }
    return {
      ...credential,
      type: "oauth",
      access: body.access_token,
      refresh: body.refresh_token,
      expires: this.now() + body.expires_in * 1000,
    };
  }

  private async refreshXai(
    credential: Extract<ValidatedPiCredential, { type: "oauth" }>,
    slot: string,
  ): Promise<ValidatedPiCredential> {
    const response = await fetchWithTimeout(
      this.fetchFn,
      XAI_TOKEN_URL,
      {
        method: "POST",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          client_id: XAI_CLIENT_ID,
          refresh_token: credential.refresh,
        }).toString(),
      },
      30_000,
    );
    const rawText = await response.text();
    const body = safeParseJsonObject(rawText);
    if (!response.ok) {
      this.throwOnHttpError(slot, response.status, rawText, body);
    }
    if (typeof body.access_token !== "string") {
      throw new Error("Pi xai refresh response missing access_token");
    }
    const refresh =
      typeof body.refresh_token === "string" && body.refresh_token.length > 0
        ? body.refresh_token
        : credential.refresh;
    const expiresIn =
      typeof body.expires_in === "number" && Number.isFinite(body.expires_in)
        ? body.expires_in
        : 3600;
    return {
      ...credential,
      type: "oauth",
      access: body.access_token,
      refresh,
      expires: this.now() + expiresIn * 1000 - 5 * 60 * 1000,
    };
  }

  watch(onChange: () => void, pollIntervalMs: number): () => void {
    return watchPathsAndPoll([this.authFilePath], onChange, pollIntervalMs, false);
  }
}

function safeParseJsonObject(raw: string): Record<string, unknown> {
  try {
    const parsed = JSON.parse(raw) as unknown;
    return isPlainObject(parsed) ? parsed : {};
  } catch {
    return {};
  }
}
