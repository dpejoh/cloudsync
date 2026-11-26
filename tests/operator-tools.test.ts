import assert from "node:assert/strict";
import { execFile, spawnSync } from "node:child_process";
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import type { TestContext } from "node:test";
import { promisify } from "node:util";
import { backupVault, restoreVault, verifyBackup } from "../src/server/node/operator.ts";
import { createHttpServer, listen } from "../src/server/node/http.ts";
import { openStores, provisionOwner } from "../src/server/node/runtime.ts";
import { lockStorage } from "../src/server/node/storage-lock.ts";
import { ProtocolService } from "../src/server/service.ts";
import { endpoints } from "../src/protocol/v1.ts";

async function workspace(t: TestContext): Promise<string> {
  const directory = await mkdtemp(join(tmpdir(), "cloudsync-operator-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  return directory;
}

const execFileAsync = promisify(execFile);

function cli(...args: string[]) {
  return spawnSync(process.execPath, ["src/server/node/main.ts", ...args], { encoding: "utf8", timeout: 10_000 });
}

async function cliAsync(env: Record<string, string>, ...args: string[]) {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, ["src/server/node/main.ts", ...args], {
      encoding: "utf8",
      timeout: 10_000,
      env: { ...process.env, ...env },
    });
    return { status: 0, stdout, stderr };
  } catch (error) {
    const failure = error as { code?: number; stdout?: string; stderr?: string };
    return { status: typeof failure.code === "number" ? failure.code : 1, stdout: failure.stdout ?? "", stderr: failure.stderr ?? "" };
  }
}

test("the operator CLI refuses a held service lock and restores a verified backup into a fresh generation", async (t) => {
  const directory = await workspace(t);
  const data = join(directory, "data");
  const archive = join(directory, "backup");
  const restored = join(directory, "recovery");
  const provision = cli("provision-owner", data);
  assert.equal(provision.status, 0);
  const { vaultId, generation } = JSON.parse(provision.stdout);
  const release = lockStorage(data);
  try {
    const refused = cli("backup", data, archive);
    assert.equal(refused.status, 1);
    assert.match(refused.stderr, /in use or cannot be locked/);
  } finally { release(); }

  const backedUp = cli("backup", data, archive);
  assert.equal(backedUp.status, 0, backedUp.stderr);
  assert.deepEqual((await readdir(archive)).sort(), ["blobs", "manifest.json", "vault.sqlite"]);
  assert.equal(cli("verify-backup", archive).status, 0);
  const recovered = cli("restore-new-generation", archive, restored);
  assert.equal(recovered.status, 0, recovered.stderr);
  const result = JSON.parse(recovered.stdout);
  assert.equal(result.vaultId, vaultId);
  assert.notEqual(result.generation, generation);
  assert.deepEqual(JSON.parse(cli("verify-vault", restored).stdout), result);
});

test("checked restore rejects corrupt metadata and preserves an existing target directory", async (t) => {
  const directory = await workspace(t);
  const data = join(directory, "data");
  const archive = join(directory, "archive");
  const existing = join(directory, "existing");
  const newTarget = join(directory, "fresh");
  await provisionOwner(data);
  await backupVault(data, archive);
  await mkdir(existing);
  await writeFile(join(existing, "keep.txt"), "synthetic owner data");
  await assert.rejects(restoreVault(archive, existing), { code: "EEXIST" });
  assert.equal(await readFile(join(existing, "keep.txt"), "utf8"), "synthetic owner data");

  const untracked = join(archive, "vault.sqlite-wal");
  await writeFile(untracked, "synthetic untracked data");
  await assert.rejects(verifyBackup(archive), /outside the archive format/);
  await rm(untracked);

  const sqlite = join(archive, "vault.sqlite");
  const altered = await readFile(sqlite);
  altered[0] = (altered[0] ?? 0) ^ 1;
  await writeFile(sqlite, altered);
  await assert.rejects(verifyBackup(archive), /checksum failed/);
  await assert.rejects(restoreVault(archive, newTarget), /checksum failed/);
  assert.ok(!(await readdir(directory)).includes("fresh"));
});

test("owner CLI issues invitations, lists devices, and revokes devices using a protected owner file", async (t) => {
  const directory = await workspace(t);
  const data = join(directory, "data");
  const ownerFile = join(directory, "owner.json");
  const provisioned = await provisionOwner(data);
  await writeFile(ownerFile, JSON.stringify(provisioned), { mode: 0o600 });
  const stores = await openStores(data);
  t.after(() => stores.vault.close());
  const server = createHttpServer(new ProtocolService(stores));
  const port = await listen(server, "127.0.0.1", 0);
  t.after(() => new Promise<void>((resolve) => server.close(() => resolve())));
  const origin = `http://127.0.0.1:${port}`;

  // Rejects plain HTTP without explicit loopback opt-in.
  assert.equal((await cliAsync({}, "issue-invitation", origin, ownerFile)).status, 1);

  const invited = await cliAsync({ CLOUDSYNC_ALLOW_LOOPBACK_HTTP: "1" }, "issue-invitation", origin, ownerFile);
  assert.equal(invited.status, 0, invited.stderr);
  const { invitation } = JSON.parse(invited.stdout) as { invitation: string };
  const redeemed = await fetch(`${origin}${endpoints.redeem}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ invitation }),
  });
  assert.equal(redeemed.status, 200);
  const { deviceId } = await redeemed.json() as { deviceId: string };

  const listed = await cliAsync({ CLOUDSYNC_ALLOW_LOOPBACK_HTTP: "1" }, "list-devices", origin, ownerFile);
  assert.equal(listed.status, 0, listed.stderr);
  const { devices } = JSON.parse(listed.stdout) as { devices: { deviceId: string; revokedAtMs: number | null }[] };
  assert.equal(devices.length, 1);
  assert.equal(devices[0]?.deviceId, deviceId);
  assert.equal(devices[0]?.revokedAtMs, null);

  const revoked = await cliAsync({ CLOUDSYNC_ALLOW_LOOPBACK_HTTP: "1" }, "revoke-device", origin, ownerFile, deviceId);
  assert.equal(revoked.status, 0, revoked.stderr);
  const listedAfter = await cliAsync({ CLOUDSYNC_ALLOW_LOOPBACK_HTTP: "1" }, "list-devices", origin, ownerFile);
  const after = JSON.parse(listedAfter.stdout) as { devices: { deviceId: string; revokedAtMs: number | null }[] };
  assert.ok(after.devices[0]?.revokedAtMs !== null);
});
