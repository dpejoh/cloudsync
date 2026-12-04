import { resolve } from "node:path";
import { mkdir } from "node:fs/promises";
import { createHttpServer, listen } from "./http.ts";
import { openStores, provisionOwner } from "./runtime.ts";
import { NodeMetrics } from "./metrics.ts";
import { backupVault, restoreVault, revokeStoredDevice, verifyBackup, verifyVault } from "./operator.ts";
import { issueInvitationCli, listDevicesCli, revokeDeviceCli } from "./owner-cli.ts";
import { lockStorage } from "./storage-lock.ts";
import { NodeVaultManager } from "./vault-manager.ts";

function readPositiveInteger(value: string | undefined, fallback: number, setting: string): number {
  if (value === undefined) return fallback;
  const number = Number(value);
  if (!Number.isSafeInteger(number) || number < 1 || String(number) !== value) throw new Error(`Invalid ${setting}`);
  return number;
}

async function main(): Promise<void> {
  process.umask(0o077);
  const [command, rawFirst, rawSecond, rawThird, ...remaining] = process.argv.slice(2);
  const single = ["provision-owner", "serve", "verify-backup", "verify-vault"].includes(command ?? "");
  const double = ["backup", "restore-new-generation", "revoke-stored-device", "issue-invitation", "list-devices"].includes(command ?? "");
  const triple = ["revoke-device"].includes(command ?? "");
  if (!rawFirst || remaining.length !== 0 ||
      !(single && rawSecond === undefined && rawThird === undefined ||
        double && rawSecond !== undefined && rawThird === undefined ||
        triple && rawSecond !== undefined && rawThird !== undefined)) {
    throw new Error("Usage: provision-owner <data-dir> | serve <data-dir> | backup <data-dir> <archive> | verify-backup <archive> | restore-new-generation <archive> <new-data-dir> | verify-vault <data-dir> | revoke-stored-device <data-dir> <device-id> | issue-invitation <origin> <owner-json> | list-devices <origin> <owner-json> | revoke-device <origin> <owner-json> <device-id>");
  }
  if (command === "issue-invitation" || command === "list-devices" || command === "revoke-device") {
    let report;
    if (command === "issue-invitation") report = await issueInvitationCli(rawFirst, resolve(rawSecond!));
    if (command === "list-devices") report = await listDevicesCli(rawFirst, resolve(rawSecond!));
    if (command === "revoke-device") report = await revokeDeviceCli(rawFirst, resolve(rawSecond!), rawThird!);
    if (report) process.stdout.write(`${JSON.stringify(report)}\n`);
    return;
  }
  const directory = resolve(rawFirst);
  if (command === "provision-owner") {
    await mkdir(directory, { recursive: true, mode: 0o700 });
    const release = lockStorage(directory);
    try { process.stdout.write(`${JSON.stringify(await provisionOwner(directory))}\n`); }
    finally { release(); }
    return;
  }
  if (command !== "serve") {
    let report;
    if (command === "backup") report = await backupVault(directory, resolve(rawSecond!));
    if (command === "verify-backup") report = await verifyBackup(directory);
    if (command === "restore-new-generation") report = await restoreVault(directory, resolve(rawSecond!));
    if (command === "verify-vault") report = await verifyVault(directory);
    if (command === "revoke-stored-device") await revokeStoredDevice(directory, rawSecond!);
    if (report) process.stdout.write(`${JSON.stringify(report)}\n`);
    return;
  }

  const host = process.env.CLOUDSYNC_HOST ?? "127.0.0.1";
  const port = readPositiveInteger(process.env.CLOUDSYNC_PORT, 8080, "CLOUDSYNC_PORT");
  if (port > 65_535) throw new Error("Invalid CLOUDSYNC_PORT");
  const trustProxy = process.env.CLOUDSYNC_TRUST_PROXY === "1";
  const maxVaultCiphertextBytes = process.env.CLOUDSYNC_QUOTA_BYTES === undefined
    ? undefined
    : readPositiveInteger(process.env.CLOUDSYNC_QUOTA_BYTES, 0, "CLOUDSYNC_QUOTA_BYTES");
  const requestsPerMinute = process.env.CLOUDSYNC_REQUESTS_PER_MINUTE === undefined
    ? undefined
    : readPositiveInteger(process.env.CLOUDSYNC_REQUESTS_PER_MINUTE, 0, "CLOUDSYNC_REQUESTS_PER_MINUTE");
  const allowedOrigins = process.env.CLOUDSYNC_ALLOWED_ORIGINS?.split(",").map((origin) => origin.trim()).filter(Boolean);
  if (allowedOrigins?.some((origin) => !/^[a-z][a-z0-9+.-]*:\/\/[a-z\d.:[\]-]+$/i.test(origin))) {
    throw new Error("Invalid CLOUDSYNC_ALLOWED_ORIGINS");
  }
  const limits = maxVaultCiphertextBytes === undefined ? undefined : { maxVaultCiphertextBytes };
  const release = lockStorage(directory);
  const stores = await openStores(directory, limits).catch((error: unknown) => {
    release();
    throw error;
  });
  const manager = new NodeVaultManager({
    directory,
    primaryVault: stores.vault,
    primaryBlobs: stores.blobs,
    ...(limits ? { limits } : {}),
    ...(requestsPerMinute === undefined ? {} : { requestsPerMinute }),
    ...(process.env.CLOUDSYNC_SETUP_TOKEN ? { setupToken: process.env.CLOUDSYNC_SETUP_TOKEN } : {}),
  });
  const server = createHttpServer(manager, allowedOrigins, new NodeMetrics(stores.vault, directory), trustProxy, manager);
  let collecting: Promise<void> | undefined;
  const collect = () => {
    collecting = manager.collectGarbage().catch(() => { process.stderr.write("CloudSync collection failed\n"); });
  };
  try {
    await manager.checkReady();
    await listen(server, host, port);
  } catch (error) {
    manager.close();
    release();
    throw error;
  }
  collect();
  const interval = setInterval(collect, 60 * 60 * 1000);
  const shutdown = () => {
    clearInterval(interval);
    manager.closeAllWake();
    server.close(() => {
      void (async () => {
        await collecting;
        try { manager.close(); } finally { release(); }
      })().catch(() => { process.exitCode = 1; });
    });
  };
  process.once("SIGTERM", shutdown);
  process.once("SIGINT", shutdown);
}

void main().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : "unknown failure";
  process.stderr.write(`CloudSync startup failed: ${message}\n`);
  process.exitCode = 1;
});
