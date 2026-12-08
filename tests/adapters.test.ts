import { mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  AntigravityAuthAdapter,
  encodeGoKeyringPayload,
} from "../server/adapters/antigravity";
import {
  ClaudeAuthAdapter,
  isClaudeAuthSuppressed,
  resolveClaudeKeychainRoute,
} from "../server/adapters/claude";
import {
  InvalidGrantError,
  KeychainOverflowError,
} from "../server/adapters/interface";
import {
  MistralVibeAuthAdapter,
  upsertEnvFileLine,
} from "../server/adapters/mistral-vibe";
import { PiAuthAdapter } from "../server/adapters/pi";
import {
  type CommandRunner,
  writeMacosKeychain,
} from "../server/adapters/store-utils";
import { hashAccountFingerprint, hashPayload, sha256Hex } from "../server/redact";
import type { AuthRecordEnvelope } from "../shared/types";

describe("provider adapters", () => {
  const tempDirs: string[] = [];

  afterEach(async () => {
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop()!;
      await rm(dir, { recursive: true, force: true });
    }
  });

  describe("ClaudeAuthAdapter", () => {
    it("matches claude-usage-source env suppression and keychain suffix derivation", () => {
      expect(isClaudeAuthSuppressed({})).toBe(false);
      expect(
        isClaudeAuthSuppressed({ ANTHROPIC_BASE_URL: "https://api.anthropic.com/" }),
      ).toBe(false);
      expect(isClaudeAuthSuppressed({ ANTHROPIC_API_KEY: "test-key" })).toBe(true);
      expect(isClaudeAuthSuppressed({ ANTHROPIC_AUTH_TOKEN: "test-tok" })).toBe(true);
      expect(isClaudeAuthSuppressed({ CLAUDE_CODE_OAUTH_TOKEN: "test-tok" })).toBe(true);
      expect(
        isClaudeAuthSuppressed({ ANTHROPIC_BASE_URL: "https://proxy.example.com" }),
      ).toBe(true);
      expect(isClaudeAuthSuppressed({ CLAUDE_CODE_USE_BEDROCK: "1" })).toBe(true);
      expect(isClaudeAuthSuppressed({ CLAUDE_CODE_USE_VERTEX: "true" })).toBe(true);
      expect(isClaudeAuthSuppressed({ CLAUDE_CODE_USE_FOUNDRY: "yes" })).toBe(true);

      const dir = "/tmp/custom-claude";
      const expectedSuffix = sha256Hex(dir.normalize("NFC")).slice(0, 8);
      expect(
        resolveClaudeKeychainRoute({ CLAUDE_CONFIG_DIR: dir, USER: "alice" }),
      ).toEqual({
        service: `Claude Code-credentials-${expectedSuffix}`,
        account: "alice",
      });
      expect(
        resolveClaudeKeychainRoute({
          CLAUDE_SECURESTORAGE_CONFIG_DIR: "",
          CLAUDE_CONFIG_DIR: dir,
          USER: "bad user name!",
        }),
      ).toEqual({
        service: "Claude Code-credentials",
        account: "claude-code-user",
      });
    });

    it("writes <=4032 bytes via security -i stdin and >4032 bytes via argv -X hex while preserving mcpOAuth", async () => {
      const calls: Array<{ cmd: string; args: string[]; stdin?: string }> = [];
      let storedJson = JSON.stringify({
        claudeAiOauth: {
          accessToken: "old-token",
          refreshToken: "old-refresh",
          expiresAt: 1000,
        },
        mcpOAuth: { server1: { token: "keep-me" } },
      });

      const runner: CommandRunner = async (cmd, args, options) => {
        calls.push({ cmd, args, stdin: options?.stdin });
        if (args[0] === "find-generic-password") {
          return { stdout: storedJson, stderr: "", exitCode: 0 };
        }
        if (args[0] === "-i" && options?.stdin) {
          const hexMatch = options.stdin.match(/-X\s+([0-9a-fA-F]+)/);
          if (hexMatch) {
            storedJson = Buffer.from(hexMatch[1], "hex").toString("utf8");
          }
          return { stdout: "", stderr: "", exitCode: 0 };
        }
        if (args[0] === "add-generic-password") {
          const xIdx = args.indexOf("-X");
          storedJson = Buffer.from(args[xIdx + 1], "hex").toString("utf8");
          return { stdout: "", stderr: "", exitCode: 0 };
        }
        return { stdout: "", stderr: "unexpected", exitCode: 1 };
      };

      const adapter = new ClaudeAuthAdapter({
        platform: "darwin",
        env: { USER: "alice" },
        homeDir: "/nonexistent",
        runner,
        originServerId: () => "srv_A",
        now: () => 5000,
      });

      const smallPayload = {
        claudeAiOauth: {
          accessToken: "new-small-token",
          refreshToken: "new-small-refresh",
          expiresAt: 9000,
        },
      };
      await adapter.writeSlot({
        meta: {
          provider: "claude",
          slot: "default",
          kind: "oauth",
          generation: 2,
          updatedAtMs: 5000,
          expiresAtMs: 9000,
          hasRefreshToken: true,
          originServerId: "srv_A",
          accountFingerprint: "",
          payloadHash: hashPayload(smallPayload),
          source: "refresh",
        },
        payload: smallPayload,
      });

      const stdinWrite = calls.find((c) => c.args[0] === "-i");
      expect(stdinWrite).toBeDefined();
      expect(stdinWrite?.args).toEqual(["-i"]);
      expect(JSON.parse(storedJson)).toEqual({
        mcpOAuth: { server1: { token: "keep-me" } },
        claudeAiOauth: smallPayload.claudeAiOauth,
      });

      storedJson = JSON.stringify({
        claudeAiOauth: smallPayload.claudeAiOauth,
        mcpOAuth: { bigServer: { blob: "x".repeat(5000) } },
      });
      calls.length = 0;

      const updatedPayload = {
        claudeAiOauth: {
          accessToken: "new-large-path-token",
          refreshToken: "new-large-path-refresh",
          expiresAt: 19000,
        },
      };
      await adapter.writeSlot({
        meta: {
          provider: "claude",
          slot: "default",
          kind: "oauth",
          generation: 3,
          updatedAtMs: 6000,
          expiresAtMs: 19000,
          hasRefreshToken: true,
          originServerId: "srv_A",
          accountFingerprint: "",
          payloadHash: hashPayload(updatedPayload),
          source: "refresh",
        },
        payload: updatedPayload,
      });

      const argvWrite = calls.find((c) => c.args[0] === "add-generic-password");
      expect(argvWrite).toBeDefined();
      expect(argvWrite?.args).toContain("-X");
      const finalObj = JSON.parse(storedJson) as {
        claudeAiOauth: { accessToken: string };
        mcpOAuth: { bigServer: { blob: string } };
      };
      expect(finalObj.claudeAiOauth.accessToken).toBe("new-large-path-token");
      expect(finalObj.mcpOAuth.bigServer.blob).toHaveLength(5000);
    });

    it("checks full security -i stdin command length for 500-byte vs 2500-byte payloads", async () => {
      const calls: Array<{ cmd: string; args: string[]; stdin?: string }> = [];
      const runner: CommandRunner = async (cmd, args, options) => {
        calls.push({ cmd, args, stdin: options?.stdin });
        return { stdout: "", stderr: "", exitCode: 0 };
      };

      await writeMacosKeychain(runner, "TestService", "alice", "a".repeat(500));
      expect(calls).toHaveLength(1);
      expect(calls[0].args).toEqual(["-i"]);
      expect(calls[0].stdin).toContain("-X ");
      expect(Buffer.byteLength(calls[0].stdin!, "utf8")).toBeLessThanOrEqual(4032);

      calls.length = 0;
      await writeMacosKeychain(runner, "TestService", "alice", "b".repeat(2500));
      expect(calls).toHaveLength(1);
      expect(calls[0].args[0]).toBe("add-generic-password");
      expect(calls[0].args).toContain("-X");
      expect(calls[0].stdin).toBeUndefined();
    });

    it("aborts write when keychainOverflow is present and retries optimistic CAS on mcpOAuth mutation", async () => {
      const overflowRunner: CommandRunner = async (_cmd, args) => {
        if (args[0] === "find-generic-password") {
          return {
            stdout: JSON.stringify({
              claudeAiOauth: { accessToken: "t1" },
              keychainOverflow: { slots: 2 },
            }),
            stderr: "",
            exitCode: 0,
          };
        }
        return { stdout: "", stderr: "", exitCode: 0 };
      };

      const overflowAdapter = new ClaudeAuthAdapter({
        platform: "darwin",
        env: { USER: "alice" },
        homeDir: "/nonexistent",
        runner: overflowRunner,
      });

      const payload = { claudeAiOauth: { accessToken: "t2" } };
      await expect(
        overflowAdapter.writeSlot({
          meta: {
            provider: "claude",
            slot: "default",
            kind: "oauth",
            generation: 2,
            updatedAtMs: 1000,
            hasRefreshToken: false,
            originServerId: "srv_A",
            accountFingerprint: "",
            payloadHash: hashPayload(payload),
            source: "refresh",
          },
          payload,
        }),
      ).rejects.toBeInstanceOf(KeychainOverflowError);

      let readCount = 0;
      let writtenJson = "";
      const casRunner: CommandRunner = async (_cmd, args, options) => {
        if (args[0] === "find-generic-password") {
          readCount += 1;
          const mcpVersion = readCount === 1 ? "v1" : "v2";
          return {
            stdout: JSON.stringify({
              claudeAiOauth: { accessToken: "t1" },
              mcpOAuth: { server: mcpVersion },
            }),
            stderr: "",
            exitCode: 0,
          };
        }
        if (args[0] === "-i" && options?.stdin) {
          const hexMatch = options.stdin.match(/-X\s+([0-9a-fA-F]+)/);
          if (hexMatch) {
            writtenJson = Buffer.from(hexMatch[1], "hex").toString("utf8");
          }
          return { stdout: "", stderr: "", exitCode: 0 };
        }
        return { stdout: "", stderr: "", exitCode: 0 };
      };

      const casAdapter = new ClaudeAuthAdapter({
        platform: "darwin",
        env: { USER: "alice" },
        homeDir: "/nonexistent",
        runner: casRunner,
      });

      await casAdapter.writeSlot({
        meta: {
          provider: "claude",
          slot: "default",
          kind: "oauth",
          generation: 2,
          updatedAtMs: 1000,
          hasRefreshToken: false,
          originServerId: "srv_A",
          accountFingerprint: "",
          payloadHash: hashPayload(payload),
          source: "refresh",
        },
        payload,
      });

      expect(readCount).toBe(4);
      expect(JSON.parse(writtenJson)).toEqual({
        mcpOAuth: { server: "v2" },
        claudeAiOauth: { accessToken: "t2" },
      });
    });

    it("refreshes Claude OAuth tokens and classifies invalid_grant", async () => {
      const dir = await mkdtemp(join(tmpdir(), "paseo-claude-linux-"));
      tempDirs.push(dir);

      const fetchMock = vi
        .fn<typeof fetch>()
        .mockResolvedValueOnce(
          new Response(
            JSON.stringify({
              access_token: "fresh-access",
              refresh_token: "fresh-refresh",
              expires_in: 3600,
            }),
            { status: 200 },
          ),
        )
        .mockResolvedValueOnce(
          new Response(JSON.stringify({ error: "invalid_grant" }), {
            status: 400,
          }),
        );

      const adapter = new ClaudeAuthAdapter({
        platform: "linux",
        env: { CLAUDE_CONFIG_DIR: dir },
        homeDir: dir,
        fetchFn: fetchMock,
        originServerId: () => "srv_A",
        now: () => 10_000,
      });

      const initialPayload = {
        claudeAiOauth: {
          accessToken: "old-access",
          refreshToken: "old-refresh",
          expiresAt: 1000,
          subscriptionType: "max",
        },
      };
      const env: AuthRecordEnvelope = {
        meta: {
          provider: "claude",
          slot: "default",
          kind: "oauth",
          generation: 1,
          updatedAtMs: 1000,
          expiresAtMs: 1000,
          hasRefreshToken: true,
          originServerId: "srv_A",
          accountFingerprint: "",
          payloadHash: hashPayload(initialPayload),
          source: "import",
        },
        payload: initialPayload,
      };

      const refreshed = await adapter.refreshSlot(env);
      expect(refreshed?.meta.generation).toBe(2);
      expect(refreshed?.meta.expiresAtMs).toBe(10_000 + 3_600_000);
      expect(
        (refreshed?.payload.claudeAiOauth as { accessToken: string; subscriptionType: string })
          .accessToken,
      ).toBe("fresh-access");
      expect(
        (refreshed?.payload.claudeAiOauth as { subscriptionType: string })
          .subscriptionType,
      ).toBe("max");

      await adapter.writeSlot(refreshed!);
      const fileStat = await stat(join(dir, ".credentials.json"));
      expect(fileStat.mode & 0o777).toBe(0o600);

      await expect(adapter.refreshSlot(refreshed!)).rejects.toBeInstanceOf(
        InvalidGrantError,
      );
    });
  });

  describe("PiAuthAdapter", () => {
    it("enforces strict typed objects, blocks !command, respects syncPiEnvRefs, and merges with proper-lockfile", async () => {
      const dir = await mkdtemp(join(tmpdir(), "paseo-pi-"));
      tempDirs.push(dir);
      const authPath = join(dir, "auth.json");

      await writeFile(
        authPath,
        JSON.stringify({
          bareStringInvalid: "sk-should-be-ignored",
          cmdAttack: { type: "api_key", key: "!rm -rf /" },
          envBare: { type: "api_key", key: "MY_API_KEY" },
          envTemplate: { type: "api_key", key: "${MY_OTHER_KEY}" },
          zai: { type: "api_key", key: "literal-zai-key-123" },
          openai: {
            type: "oauth",
            access: "oa-access",
            refresh: "oa-refresh",
            expires: 50000,
            clientId: "cid-1",
          },
        }),
        "utf8",
      );

      let syncEnvRefs = false;
      const adapter = new PiAuthAdapter({
        env: { PI_CODING_AGENT_DIR: dir },
        homeDir: dir,
        getSyncPiEnvRefs: () => syncEnvRefs,
        originServerId: () => "srv_A",
        now: () => 20_000,
      });

      const readDefault = await adapter.readAll();
      expect(readDefault.map((r) => r.meta.slot).sort()).toEqual(["openai", "zai"]);

      syncEnvRefs = true;
      const readWithEnvRefs = await adapter.readAll();
      expect(readWithEnvRefs.map((r) => r.meta.slot).sort()).toEqual([
        "envBare",
        "envTemplate",
        "openai",
        "zai",
      ]);

      syncEnvRefs = false;
      await expect(
        adapter.writeSlot({
          meta: {
            provider: "pi",
            slot: "evil",
            kind: "api_key",
            generation: 1,
            updatedAtMs: 1,
            hasRefreshToken: false,
            originServerId: "srv_A",
            accountFingerprint: "",
            payloadHash: "h",
            source: "login",
          },
          payload: { type: "api_key", key: "!id" },
        }),
      ).rejects.toThrow("executable !command");

      await expect(
        adapter.writeSlot({
          meta: {
            provider: "pi",
            slot: "bad",
            kind: "api_key",
            generation: 1,
            updatedAtMs: 1,
            hasRefreshToken: false,
            originServerId: "srv_A",
            accountFingerprint: "",
            payloadHash: "h",
            source: "login",
          },
          payload: { raw: "not-a-typed-entry" },
        }),
      ).rejects.toThrow("Invalid Pi credential schema");

      const updatedZaiPayload = { type: "api_key", key: "literal-zai-key-updated" };
      await adapter.writeSlot({
        meta: {
          provider: "pi",
          slot: "zai",
          kind: "api_key",
          generation: 2,
          updatedAtMs: 25_000,
          hasRefreshToken: false,
          originServerId: "srv_A",
          accountFingerprint: "",
          payloadHash: hashPayload(updatedZaiPayload),
          source: "login",
        },
        payload: updatedZaiPayload,
      });

      const saved = JSON.parse(await readFile(authPath, "utf8")) as Record<
        string,
        unknown
      >;
      expect(saved.zai).toEqual(updatedZaiPayload);
      expect(saved.openai).toEqual({
        type: "oauth",
        access: "oa-access",
        refresh: "oa-refresh",
        expires: 50000,
        clientId: "cid-1",
      });
      const fileStat = await stat(authPath);
      expect(fileStat.mode & 0o777).toBe(0o600);
    });

    it("refreshes built-in Pi OAuth slots and skips openrouter and custom slots", async () => {
      const fetchMock = vi.fn<typeof fetch>(async (url) => {
        const href = String(url);
        if (href.includes("platform.claude.com")) {
          return new Response(
            JSON.stringify({
              access_token: "anth-next",
              refresh_token: "anth-ref-next",
              expires_in: 3600,
            }),
            { status: 200 },
          );
        }
        if (href.includes("auth.openai.com/api/accounts/oauth/token")) {
          return new Response(
            JSON.stringify({
              access_token: "oa-next",
              refresh_token: "oa-ref-next",
              expires_in: 3600,
              scope: "openid chatgpt.tokens.use.direct",
            }),
            { status: 200 },
          );
        }
        return new Response("{}", { status: 404 });
      });

      const adapter = new PiAuthAdapter({
        fetchFn: fetchMock,
        originServerId: () => "srv_A",
        now: () => 1_000_000,
      });

      const openaiPayload = {
        type: "oauth",
        access: "oa-old",
        refresh: "oa-ref",
        expires: 900_000,
        clientId: "cid-xyz",
      };
      const openaiRefreshed = await adapter.refreshSlot({
        meta: {
          provider: "pi",
          slot: "openai",
          kind: "oauth",
          generation: 1,
          updatedAtMs: 1000,
          expiresAtMs: 900_000,
          hasRefreshToken: true,
          originServerId: "srv_A",
          accountFingerprint: "",
          payloadHash: hashPayload(openaiPayload),
          source: "import",
        },
        payload: openaiPayload,
      });
      expect(openaiRefreshed?.payload.access).toBe("oa-next");
      expect(openaiRefreshed?.payload.clientId).toBe("cid-xyz");

      const customPayload = {
        type: "oauth",
        access: "c1",
        refresh: "r1",
        expires: 900_000,
      };
      expect(
        await adapter.refreshSlot({
          meta: {
            provider: "pi",
            slot: "custom-ext",
            kind: "oauth",
            generation: 1,
            updatedAtMs: 1000,
            expiresAtMs: 900_000,
            hasRefreshToken: true,
            originServerId: "srv_A",
            accountFingerprint: "",
            payloadHash: hashPayload(customPayload),
            source: "import",
          },
          payload: customPayload,
        }),
      ).toBeNull();
    });
  });

  describe("AntigravityAuthAdapter", () => {
    it("reads/writes go-keyring-base64 via stdin on macOS, falls back to 0600 JSON on Linux, and delegates refresh to agy", async () => {
      let keychainBlob = encodeGoKeyringPayload({
        token: {
          access_token: "ag-access-1",
          token_type: "Bearer",
          refresh_token: "ag-refresh-1",
          expiry: "2026-12-09T00:00:00Z",
          expires_in: 3600,
        },
        auth_method: "oauth",
        id_token_email: "User@Example.com",
      });
      const macCalls: Array<{ cmd: string; args: string[]; stdin?: string }> = [];

      const macRunner: CommandRunner = async (cmd, args, options) => {
        macCalls.push({ cmd, args, stdin: options?.stdin });
        if (cmd === "security" && args[0] === "find-generic-password") {
          return { stdout: keychainBlob, stderr: "", exitCode: 0 };
        }
        if (cmd === "security" && args[0] === "-i" && options?.stdin) {
          const hexMatch = options.stdin.match(/-X\s+([0-9a-fA-F]+)/);
          if (hexMatch) {
            keychainBlob = Buffer.from(hexMatch[1], "hex").toString("utf8");
          }
          return { stdout: "", stderr: "", exitCode: 0 };
        }
        if (cmd === "agy") {
          keychainBlob = encodeGoKeyringPayload({
            token: {
              access_token: "ag-access-2",
              token_type: "Bearer",
              refresh_token: "ag-refresh-1",
              expiry: "2026-12-09T02:00:00Z",
              expires_in: 3600,
            },
            auth_method: "oauth",
            id_token_email: "User@Example.com",
          });
          return { stdout: '{"ok":true}', stderr: "", exitCode: 0 };
        }
        return { stdout: "", stderr: "", exitCode: 1 };
      };

      const macAdapter = new AntigravityAuthAdapter({
        platform: "darwin",
        homeDir: "/nonexistent",
        runner: macRunner,
        originServerId: () => "srv_A",
        now: () => 50_000,
      });

      const read = await macAdapter.readAll();
      expect(read).toHaveLength(1);
      expect(read[0].meta.accountFingerprint).toBe(
        hashAccountFingerprint("user@example.com"),
      );
      expect(read[0].meta.expiresAtMs).toBe(Date.parse("2026-12-09T00:00:00Z"));

      const refreshed = await macAdapter.refreshSlot(read[0]);
      expect(refreshed?.meta.generation).toBe(2);
      expect(
        (refreshed?.payload.token as { access_token: string }).access_token,
      ).toBe("ag-access-2");
      expect(macCalls).toContainEqual(
        expect.objectContaining({ cmd: "agy", args: ["models"] }),
      );

      await macAdapter.writeSlot(refreshed!);
      expect(macCalls.some((c) => c.cmd === "security" && c.args[0] === "-i")).toBe(
        true,
      );

      const linuxDir = await mkdtemp(join(tmpdir(), "paseo-ag-linux-"));
      tempDirs.push(linuxDir);
      const linuxRunner: CommandRunner = async () => ({
        stdout: "",
        stderr: "no dbus",
        exitCode: 1,
      });

      const linuxAdapter = new AntigravityAuthAdapter({
        platform: "linux",
        env: { ANTIGRAVITY_HOME: linuxDir },
        homeDir: linuxDir,
        runner: linuxRunner,
      });

      await linuxAdapter.writeSlot(refreshed!);
      const fallbackPath = join(linuxDir, "cache", "antigravity-oauth-token");
      const fallbackStat = await stat(fallbackPath);
      expect(fallbackStat.mode & 0o777).toBe(0o600);
      const linuxRead = await linuxAdapter.readAll();
      expect(linuxRead).toHaveLength(1);
      expect(
        (linuxRead[0].payload.token as { access_token: string }).access_token,
      ).toBe("ag-access-2");
    });
  });

  describe("MistralVibeAuthAdapter", () => {
    it("preserves unrelated lines in ~/.vibe/.env, supports OIDC slot, and suppresses api_key when MISTRAL_API_KEY is in env", async () => {
      const dir = await mkdtemp(join(tmpdir(), "paseo-vibe-"));
      tempDirs.push(dir);
      const envFile = join(dir, ".env");
      const oidcFile = join(dir, "oidc_tokens.json");

      await writeFile(
        envFile,
        "# header\nOTHER_VAR=keep_value\nMISTRAL_API_KEY=old-key\nTRAILING=1\n",
        "utf8",
      );
      await writeFile(
        oidcFile,
        JSON.stringify({
          access_token: "oidc-access",
          refresh_token: "oidc-refresh",
          expires_at: 1_900_000_000,
          email: "dev@example.com",
        }),
        "utf8",
      );

      const failingSecretTool: CommandRunner = async () => ({
        stdout: "",
        stderr: "secret-tool unavailable",
        exitCode: 1,
      });

      const adapter = new MistralVibeAuthAdapter({
        platform: "linux",
        env: { VIBE_HOME: dir },
        homeDir: dir,
        runner: failingSecretTool,
      });

      const records = await adapter.readAll();
      expect(records.map((r) => r.meta.slot).sort()).toEqual(["api_key", "oidc"]);

      const apiKeyPayload = { apiKey: "new-mistral-key" };
      await adapter.writeSlot({
        meta: {
          provider: "mistral-vibe",
          slot: "api_key",
          kind: "api_key",
          generation: 2,
          updatedAtMs: 1000,
          hasRefreshToken: false,
          originServerId: "srv_A",
          accountFingerprint: "",
          payloadHash: hashPayload(apiKeyPayload),
          source: "login",
        },
        payload: apiKeyPayload,
      });

      const envAfter = await readFile(envFile, "utf8");
      expect(envAfter).toContain("# header\n");
      expect(envAfter).toContain("OTHER_VAR=keep_value\n");
      expect(envAfter).toContain("MISTRAL_API_KEY=new-mistral-key\n");
      expect(envAfter).toContain("TRAILING=1\n");
      const envStat = await stat(envFile);
      expect(envStat.mode & 0o777).toBe(0o600);

      expect(upsertEnvFileLine("FOO=1\n", "MISTRAL_API_KEY", "abc")).toBe(
        "FOO=1\nMISTRAL_API_KEY=abc\n",
      );

      const suppressedAdapter = new MistralVibeAuthAdapter({
        platform: "linux",
        env: { VIBE_HOME: dir, MISTRAL_API_KEY: "from-daemon-env" },
        homeDir: dir,
        runner: failingSecretTool,
      });
      const suppressedRecords = await suppressedAdapter.readAll();
      expect(suppressedRecords.map((r) => r.meta.slot)).toEqual(["oidc"]);
    });
  });
});
