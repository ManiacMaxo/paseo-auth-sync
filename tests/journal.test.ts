import { mkdtemp, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { AuthJournal } from "../server/journal";
import { hashPayload, redactError, redactMeta } from "../server/redact";
import type { AuthRecordEnvelope } from "../shared/types";

describe("journal and redaction", () => {
  const tempDirs: string[] = [];

  afterEach(async () => {
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop()!;
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("writes journal atomically with 0700 dir and 0600 file and reloads cleanly", async () => {
    const root = await mkdtemp(join(tmpdir(), "paseo-journal-"));
    tempDirs.push(root);
    const journalPath = join(root, "plugin-data", "paseo-auth-sync", "journal.json");

    const journal = new AuthJournal(journalPath);
    await journal.load();

    const payload = { token: "fake-value-123" };
    const envelope: AuthRecordEnvelope = {
      meta: {
        provider: "claude",
        slot: "default",
        kind: "oauth",
        generation: 1,
        updatedAtMs: 1000,
        expiresAtMs: 9000,
        hasRefreshToken: true,
        originServerId: "srv_A",
        accountFingerprint: "fp-1",
        payloadHash: hashPayload(payload),
        source: "import",
      },
      payload,
    };

    await journal.putEnvelope(envelope, { lastSyncAtMs: 2000 });

    const dirStat = await stat(dirname(journalPath));
    const fileStat = await stat(journalPath);
    expect(dirStat.mode & 0o777).toBe(0o700);
    expect(fileStat.mode & 0o777).toBe(0o600);

    const reloaded = new AuthJournal(journalPath);
    await reloaded.load();
    expect(reloaded.getEnvelope("claude", "default")).toEqual(envelope);

    await reloaded.advanceMetaOnly({
      ...envelope.meta,
      generation: 3,
      updatedAtMs: 3000,
    });
    expect(reloaded.getMeta("claude", "default")?.generation).toBe(3);
    expect(reloaded.getEnvelope("claude", "default")?.payload).toEqual(payload);
  });

  it("redacts secrets from metadata logs and error messages", () => {
    const payload = { accessToken: "sk-ant-1234567890abcdef1234567890" };
    const meta = {
      provider: "claude",
      slot: "default",
      kind: "oauth" as const,
      generation: 4,
      updatedAtMs: 1000,
      expiresAtMs: 5000,
      hasRefreshToken: true,
      originServerId: "srv_A",
      accountFingerprint: "abcd1234",
      payloadHash: hashPayload(payload),
      source: "refresh" as const,
    };

    const redacted = redactMeta(meta);
    expect(redacted.payloadHashPrefix).toHaveLength(8);
    expect(Object.keys(redacted)).not.toContain("payload");

    const dirtyError = new Error(
      'Failed Bearer abcdef.123456 {"access_token":"tok_secret_123","refresh_token":"ref_secret_456"} sk-proj-0123456789abcdef0123456789 ya29.a0AfB_byC1234567890abcdef',
    );
    const cleaned = redactError(dirtyError);
    expect(cleaned).not.toContain("abcdef.123456");
    expect(cleaned).not.toContain("tok_secret_123");
    expect(cleaned).not.toContain("ref_secret_456");
    expect(cleaned).not.toContain("sk-proj-0123456789");
    expect(cleaned).not.toContain("ya29.a0AfB_byC");
  });
});
