import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, test } from "vitest";
import { readLocalPaseoBootstrap } from "../server/transport/paseo-relay";

test("prefer the owner socket without reading legacy credentials", async ({ onTestFinished }) => {
  const home = await mkdtemp(join(tmpdir(), "auth-sync-"));
  onTestFinished(() => rm(home, { recursive: true, force: true }));
  const pid = join(home, "paseo.pid");
  const listen = "127.0.0.1:6767";
  const ownerEndpoint = join(home, "owner.sock");
  await writeFile(pid, JSON.stringify({ listen, ownerEndpoint }));
  expect(await readLocalPaseoBootstrap(home)).toEqual({ listen: ownerEndpoint });

  await writeFile(pid, JSON.stringify({ listen }));
  await expect(readLocalPaseoBootstrap(home)).rejects.toMatchObject({ code: "ENOENT" });
  await writeFile(join(home, "local-credential"), "legacy\n");
  expect(await readLocalPaseoBootstrap(home)).toEqual({ listen, localCredential: "legacy" });
});
