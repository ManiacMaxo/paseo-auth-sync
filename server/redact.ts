import { createHash } from "node:crypto";
import type { AuthRecordMeta } from "../shared/types";
import { InvalidGrantError } from "./adapters/interface";

export function sha256Hex(input: string): string {
  return createHash("sha256").update(input, "utf8").digest("hex");
}

function canonicalizeValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(canonicalizeValue);
  }
  if (value !== null && typeof value === "object") {
    const record = value as Record<string, unknown>;
    const sorted: Record<string, unknown> = {};
    const keys = Object.keys(record).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    for (const key of keys) {
      const entry = record[key];
      if (entry !== undefined) {
        sorted[key] = canonicalizeValue(entry);
      }
    }
    return sorted;
  }
  return value;
}

export function hashPayload(payload: Record<string, unknown>): string {
  return sha256Hex(JSON.stringify(canonicalizeValue(payload)));
}

export function hashAccountFingerprint(identifier: string): string {
  const normalized = identifier.trim().toLowerCase();
  if (!normalized) return "";
  return sha256Hex(normalized);
}

export interface RedactedRecordLog {
  provider: string;
  slot: string;
  kind: AuthRecordMeta["kind"];
  generation: number;
  expiresAtMs?: number;
  originServerId: string;
  payloadHashPrefix: string;
}

export function redactMeta(meta: AuthRecordMeta): RedactedRecordLog {
  return {
    provider: meta.provider,
    slot: meta.slot,
    kind: meta.kind,
    generation: meta.generation,
    ...(meta.expiresAtMs !== undefined ? { expiresAtMs: meta.expiresAtMs } : {}),
    originServerId: meta.originServerId,
    payloadHashPrefix: meta.payloadHash.slice(0, 8),
  };
}

const SECRET_PATTERNS: ReadonlyArray<RegExp> = [
  /Bearer\s+[A-Za-z0-9._~+/=-]+/gi,
  /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g,
  /\bsk-[A-Za-z0-9_-]{16,}\b/g,
  /\bGOCSPX-[A-Za-z0-9_-]{10,}\b/g,
  /\bya29\.[A-Za-z0-9._-]{16,}\b/g,
  /("(?:access_token|refresh_token|accessToken|refreshToken|id_token|api_key|apiKey|token|key|secret|password)"\s*:\s*")([^"]*)(")/gi,
  /((?:access_token|refresh_token|api_key|token|secret)=)([^&\s]+)/gi,
];

export function redactSecretText(input: string): string {
  let output = input;
  output = output.replace(SECRET_PATTERNS[0], "Bearer [REDACTED]");
  output = output.replace(SECRET_PATTERNS[1], "[REDACTED_JWT]");
  output = output.replace(SECRET_PATTERNS[2], "[REDACTED_KEY]");
  output = output.replace(SECRET_PATTERNS[3], "[REDACTED_CLIENT_SECRET]");
  output = output.replace(SECRET_PATTERNS[4], "[REDACTED_TOKEN]");
  output = output.replace(SECRET_PATTERNS[5], "$1[REDACTED]$3");
  output = output.replace(SECRET_PATTERNS[6], "$1[REDACTED]");
  return output;
}

export function redactError(error: unknown): string {
  const raw = error instanceof Error ? error.message : String(error);
  return redactSecretText(raw);
}

export function isInvalidGrantError(error: unknown): boolean {
  if (error instanceof InvalidGrantError) {
    return true;
  }
  const message = (error instanceof Error ? error.message : String(error)).toLowerCase();
  return (
    message.includes("invalid_grant") ||
    message.includes("refresh token revoked") ||
    message.includes("token has been expired or revoked") ||
    message.includes("unauthorized (status 401)") ||
    message.includes("unauthorized (status 403)")
  );
}
