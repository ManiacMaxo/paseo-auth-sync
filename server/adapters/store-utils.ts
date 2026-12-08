import { spawn } from "node:child_process";
import { existsSync, watch as fsWatch, type FSWatcher } from "node:fs";
import { basename, dirname } from "node:path";

export interface CommandExecResult {
  stdout: string;
  stderr: string;
  exitCode: number;
}

export type CommandRunner = (
  command: string,
  args: string[],
  options?: { stdin?: string; timeoutMs?: number },
) => Promise<CommandExecResult>;

export const MACOS_KEYCHAIN_STDIN_LIMIT_BYTES = 4032;

export const defaultCommandRunner: CommandRunner = (
  command,
  args,
  options,
) => {
  return new Promise<CommandExecResult>((resolve) => {
    const child = spawn(command, args, {
      stdio: ["pipe", "pipe", "pipe"],
      shell: false,
    });

    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let finished = false;
    let timer: ReturnType<typeof setTimeout> | null = null;

    const finalize = (result: CommandExecResult) => {
      if (finished) return;
      finished = true;
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
      resolve(result);
    };

    const timeoutMs = options?.timeoutMs ?? 10_000;
    timer = setTimeout(() => {
      child.kill("SIGKILL");
      finalize({
        stdout: Buffer.concat(stdoutChunks).toString("utf8"),
        stderr: `Command timed out after ${timeoutMs}ms`,
        exitCode: 124,
      });
    }, timeoutMs);

    child.stdout.on("data", (chunk: Buffer) => {
      stdoutChunks.push(chunk);
    });
    child.stderr.on("data", (chunk: Buffer) => {
      stderrChunks.push(chunk);
    });
    child.on("error", (error) => {
      finalize({
        stdout: "",
        stderr: error.message,
        exitCode: 127,
      });
    });
    child.on("close", (code) => {
      finalize({
        stdout: Buffer.concat(stdoutChunks).toString("utf8"),
        stderr: Buffer.concat(stderrChunks).toString("utf8"),
        exitCode: code ?? 1,
      });
    });

    if (options?.stdin !== undefined) {
      child.stdin.write(options.stdin, "utf8");
    }
    child.stdin.end();
  });
};

function escapeSecurityQuoted(value: string): string {
  return value.replaceAll("\\", "\\\\").replaceAll("\"", "\\\"");
}

function maybeDecodeMacosHex(raw: string, expectStructured: boolean): string {
  const trimmed = raw.trim();
  if (!expectStructured) return trimmed;
  if (trimmed.startsWith("{") || trimmed.startsWith("go-keyring-base64:")) {
    return trimmed;
  }
  if (trimmed.length >= 2 && trimmed.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(trimmed)) {
    const decoded = Buffer.from(trimmed, "hex").toString("utf8");
    if (decoded.startsWith("{") || decoded.startsWith("go-keyring-base64:")) {
      return decoded;
    }
  }
  return trimmed;
}

export async function readMacosKeychain(
  runner: CommandRunner,
  service: string,
  account: string,
  options?: { fallbackWithoutAccount?: boolean; expectStructured?: boolean },
): Promise<string | null> {
  const lookups: string[][] = [
    ["find-generic-password", "-a", account, "-w", "-s", service],
  ];
  if (options?.fallbackWithoutAccount) {
    lookups.push(["find-generic-password", "-w", "-s", service]);
  }

  for (const args of lookups) {
    const res = await runner("security", args, { timeoutMs: 5_000 });
    if (res.exitCode === 0 && res.stdout.trim().length > 0) {
      return maybeDecodeMacosHex(res.stdout, options?.expectStructured ?? false);
    }
  }
  return null;
}

export async function writeMacosKeychain(
  runner: CommandRunner,
  service: string,
  account: string,
  secretValue: string,
): Promise<void> {
  const hexValue = Buffer.from(secretValue, "utf8").toString("hex");
  const escapedAccount = escapeSecurityQuoted(account);
  const escapedService = escapeSecurityQuoted(service);
  const hexCommand = `add-generic-password -U -a "${escapedAccount}" -s "${escapedService}" -X ${hexValue}\n`;

  if (Buffer.byteLength(hexCommand, "utf8") <= MACOS_KEYCHAIN_STDIN_LIMIT_BYTES) {
    const res = await runner("security", ["-i"], {
      stdin: hexCommand,
      timeoutMs: 5_000,
    });
    if (res.exitCode !== 0) {
      throw new Error(
        `macOS Keychain stdin write failed for service ${service} (exit ${res.exitCode})`,
      );
    }
    return;
  }

  const res = await runner(
    "security",
    ["add-generic-password", "-U", "-a", account, "-s", service, "-X", hexValue],
    { timeoutMs: 5_000 },
  );
  if (res.exitCode !== 0) {
    throw new Error(
      `macOS Keychain hex write failed for service ${service} (exit ${res.exitCode})`,
    );
  }
}

export async function readLinuxSecretTool(
  runner: CommandRunner,
  attributes: Record<string, string>,
): Promise<string | null> {
  const args = ["lookup"];
  for (const [key, value] of Object.entries(attributes)) {
    args.push(key, value);
  }
  const res = await runner("secret-tool", args, { timeoutMs: 5_000 });
  if (res.exitCode === 0 && res.stdout.trim().length > 0) {
    return res.stdout.trim();
  }
  return null;
}

export async function writeLinuxSecretTool(
  runner: CommandRunner,
  label: string,
  attributes: Record<string, string>,
  secretValue: string,
): Promise<boolean> {
  const args = ["store", `--label=${label}`];
  for (const [key, value] of Object.entries(attributes)) {
    args.push(key, value);
  }
  const res = await runner("secret-tool", args, {
    stdin: secretValue,
    timeoutMs: 5_000,
  });
  return res.exitCode === 0;
}

export async function fetchWithTimeout(
  fetchFn: typeof fetch,
  url: string,
  init: Omit<RequestInit, "signal">,
  timeoutMs = 30_000,
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetchFn(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

export function watchPathsAndPoll(
  filePaths: readonly string[],
  onChange: () => void,
  pollIntervalMs: number,
  enablePolling: boolean,
): () => void {
  const watchers: FSWatcher[] = [];
  let debounceTimer: ReturnType<typeof setTimeout> | null = null;
  let closed = false;

  const trigger = () => {
    if (closed) return;
    if (debounceTimer !== null) {
      clearTimeout(debounceTimer);
    }
    debounceTimer = setTimeout(() => {
      debounceTimer = null;
      if (!closed) onChange();
    }, 250);
  };

  const targetsByDir = new Map<string, Set<string>>();
  for (const filePath of filePaths) {
    const dir = dirname(filePath);
    const name = basename(filePath);
    let names = targetsByDir.get(dir);
    if (!names) {
      names = new Set<string>();
      targetsByDir.set(dir, names);
    }
    names.add(name);
  }

  for (const [dir, names] of targetsByDir.entries()) {
    if (!existsSync(dir)) continue;
    try {
      const watcher = fsWatch(dir, (_eventType, filename) => {
        if (!filename || names.has(String(filename))) {
          trigger();
        }
      });
      watcher.on("error", () => undefined);
      watchers.push(watcher);
    } catch {
    }
  }

  let pollTimer: ReturnType<typeof setInterval> | null = null;
  if (enablePolling && pollIntervalMs > 0) {
    pollTimer = setInterval(() => {
      if (!closed) onChange();
    }, pollIntervalMs);
    if (typeof pollTimer === "object" && "unref" in pollTimer) {
      pollTimer.unref();
    }
  }

  return () => {
    closed = true;
    if (debounceTimer !== null) {
      clearTimeout(debounceTimer);
      debounceTimer = null;
    }
    if (pollTimer !== null) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
    for (const watcher of watchers) {
      try {
        watcher.close();
      } catch {
      }
    }
  };
}
