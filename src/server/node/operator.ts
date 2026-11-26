import { createHash } from "node:crypto";
import { constants } from "node:fs";
import { copyFile, lstat, mkdir, open, readdir, realpath, rename, rm } from "node:fs/promises";
import { basename, dirname, isAbsolute, join, relative, resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { protocolDefaults } from "../../protocol/v1.ts";
import { isId, isSecret, parseVersionDescriptor } from "../../protocol/validation.ts";
import { syncDirectory } from "./disk-blobs.ts";
import { lockStorage } from "./storage-lock.ts";
import { SqliteVaultStore } from "./sqlite-vault.ts";

export const vaultDatabaseName = "vault.sqlite";
const manifestName = "manifest.json";

interface VaultInventory {
  vaultId: string;
  generation: string;
  vaultRevision: number;
  namespaceRevision: number;
  fileVersions: { fileId: string; revision: number }[];
  blobs: { id: string; key: string; bytes: number; digest: string }[];
}

interface ArchiveFile {
  path: string;
  bytes: number;
  sha256: string;
}

interface Manifest {
  format: 1;
  capturedAtMs: number;
  vaultId: string;
  generation: string;
  revision: number;
  files: ArchiveFile[];
}

export interface VerifiedInventory {
  vaultId: string;
  generation: string;
  vaultRevision: number;
  ciphertextDigestById: Record<string, string>;
  fileVersions: VaultInventory["fileVersions"];
}

function loadInventory(database: DatabaseSync): VaultInventory {
  const checks = database.prepare("PRAGMA quick_check").all();
  if (checks.length !== 1 || checks[0]?.quick_check !== "ok" || database.prepare("PRAGMA foreign_key_check").get()) {
    throw new Error("SQLite integrity or reference check failed");
  }
  const state = database.prepare(`SELECT vault_id AS vaultId, generation, revision AS vaultRevision,
    namespace_revision AS namespaceRevision FROM vault WHERE singleton = 1`).get();
  if (!state || !isId(state.vaultId) || !isId(state.generation) || typeof state.vaultRevision !== "number" ||
      !Number.isSafeInteger(state.vaultRevision) || state.vaultRevision < 0 || typeof state.namespaceRevision !== "number" ||
      !Number.isSafeInteger(state.namespaceRevision) || state.namespaceRevision < 0 || state.namespaceRevision > state.vaultRevision) {
    throw new Error("Vault identity or revision is invalid");
  }

  const blobs = database.prepare(`SELECT id, object_key AS key, size AS bytes, digest, state FROM blobs
    WHERE EXISTS(SELECT 1 FROM version_blobs WHERE blob_id = blobs.id) ORDER BY object_key`).all().map((row) => {
    if (!isId(row.id) || !isId(row.key) || !isSecret(row.digest) || row.state !== "ready" || typeof row.bytes !== "number" ||
      row.bytes < protocolDefaults.authenticationTagBytes || row.bytes > protocolDefaults.maxCiphertextChunkBytes) {
      throw new Error("A version references an invalid ciphertext record");
    }
    return { id: row.id, key: row.key, bytes: row.bytes, digest: row.digest };
  });
  const byId = new Map(blobs.map((blob) => [blob.id, blob]));
  const linked = database.prepare("SELECT blob_id AS id FROM version_blobs WHERE revision = ?");
  const versionIds = new Map<number, { fileId: string; pathTag: string | null }>();
  const fileVersions: VaultInventory["fileVersions"] = [];
  for (const row of database.prepare("SELECT revision, file_id AS fileId, version_id AS versionId, committed_at AS committedAt, descriptor FROM versions ORDER BY revision").iterate()) {
    if (typeof row.descriptor !== "string") throw new Error("Missing version descriptor");
    const descriptor = parseVersionDescriptor(JSON.parse(row.descriptor));
    if (descriptor.revision !== row.revision || descriptor.fileId !== row.fileId || descriptor.versionId !== row.versionId ||
      descriptor.committedAtMs !== row.committedAt || descriptor.revision > (state.vaultRevision as number) ||
      descriptor.namespaceRevision > (state.namespaceRevision as number)) throw new Error("Inconsistent version descriptor");
    const references = new Set(linked.all(descriptor.revision).map(({ id }) => id));
    if (references.size !== descriptor.blobs.length || descriptor.blobs.some(({ id, ciphertextBytes }) =>
      !references.has(id) || ciphertextBytes !== byId.get(id)?.bytes)) throw new Error("Inconsistent version blob references");
    versionIds.set(descriptor.revision, { fileId: descriptor.fileId, pathTag: descriptor.pathTag });
    fileVersions.push({ fileId: descriptor.fileId, revision: descriptor.revision });
  }
  for (const head of database.prepare("SELECT revision, file_id AS fileId, path_tag AS pathTag FROM heads").iterate()) {
    const version = typeof head.revision === "number" ? versionIds.get(head.revision) : undefined;
    if (!version || version.fileId !== head.fileId || version.pathTag !== head.pathTag) throw new Error("Inconsistent vault head");
  }
  return { vaultId: state.vaultId, generation: state.generation, vaultRevision: state.vaultRevision,
    namespaceRevision: state.namespaceRevision, fileVersions, blobs };
}

async function hashFile(root: string, path: string): Promise<ArchiveFile> {
  const file = await open(join(root, path), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const status = await file.stat();
    if (!status.isFile()) throw new Error("Backup input is not a regular file");
    const hash = createHash("sha256");
    let length = 0;
    for await (const chunk of file.createReadStream({ autoClose: false })) {
      length += (chunk as Buffer).byteLength;
      hash.update(chunk as Buffer);
    }
    if (length !== status.size) throw new Error("Backup input changed while hashing");
    return { path, bytes: status.size, sha256: hash.digest("hex") };
  } finally { await file.close(); }
}

async function flushFile(path: string): Promise<void> {
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try { await file.sync(); } finally { await file.close(); }
}

async function copyVerified(source: string, destination: string, expected: ArchiveFile, temporaryName = expected.path): Promise<void> {
  await copyFile(join(source, expected.path), join(destination, temporaryName), constants.COPYFILE_EXCL);
  const copied = await hashFile(destination, temporaryName);
  if (copied.bytes !== expected.bytes || copied.sha256 !== expected.sha256) throw new Error("Backup copy failed verification");
  await flushFile(join(destination, temporaryName));
}

function ensureSeparate(first: string, second: string): void {
  const apart = (parent: string, child: string) => {
    const candidate = relative(parent, child);
    return candidate === ".." || candidate.startsWith("../") || isAbsolute(candidate);
  };
  if (!apart(first, second) || !apart(second, first)) throw new Error("Source and destination must be separate directories");
}

function checkpoint(database: DatabaseSync): void {
  if (database.prepare("PRAGMA wal_checkpoint(TRUNCATE)").get()?.busy !== 0) throw new Error("SQLite could not finish its WAL checkpoint");
}

function compactBackup(database: DatabaseSync, capturedAtMs: number): void {
  database.exec("BEGIN IMMEDIATE");
  try {
    database.exec(`UPDATE blobs SET state = 'released' WHERE NOT EXISTS (SELECT 1 FROM version_blobs WHERE blob_id = blobs.id);
      UPDATE vault SET blob_bytes = COALESCE((SELECT SUM(size) FROM blobs WHERE state = 'ready'), 0);
      DELETE FROM invitations;
      DELETE FROM requests;`);
    database.prepare("UPDATE vault SET last_backup_at = ?").run(capturedAtMs);
    database.exec("COMMIT");
  } catch (error) { database.exec("ROLLBACK"); throw error; }
  checkpoint(database);
  database.exec("PRAGMA journal_mode = DELETE");
}

async function checkDirectories(directory: string): Promise<void> {
  if (!(await lstat(directory)).isDirectory() || !(await lstat(join(directory, "blobs"))).isDirectory()) {
    throw new Error("Backup and data directories must be real directories");
  }
}

async function makeManifest(directory: string, inventory: VaultInventory, capturedAtMs: number): Promise<Manifest> {
  const files = [await hashFile(directory, vaultDatabaseName)];
  for (const blob of inventory.blobs) {
    const file = await hashFile(directory, `blobs/${blob.key}`);
    if (file.bytes !== blob.bytes || file.sha256 !== Buffer.from(blob.digest, "base64url").toString("hex")) throw new Error("Referenced ciphertext failed verification");
    files.push(file);
  }
  return { format: 1, capturedAtMs, vaultId: inventory.vaultId, generation: inventory.generation, revision: inventory.vaultRevision, files };
}

export async function backupVault(sourcePath: string, archivePath: string, capturedAtMs = Date.now()): Promise<VerifiedInventory> {
  const source = await realpath(sourcePath);
  const candidate = resolve(archivePath);
  const archive = join(await realpath(dirname(candidate)), basename(candidate));
  ensureSeparate(source, archive);
  await checkDirectories(source);
  const release = lockStorage(source);
  let database: DatabaseSync | undefined;
  let created = false;
  try {
    await hashFile(source, vaultDatabaseName);
    new SqliteVaultStore(join(source, vaultDatabaseName)).close();
    database = new DatabaseSync(join(source, vaultDatabaseName), { enableForeignKeyConstraints: true });
    checkpoint(database);
    const inventory = loadInventory(database);
    const sourceManifest = await makeManifest(source, inventory, capturedAtMs);
    await mkdir(archive, { mode: 0o700 });
    created = true;
    await mkdir(join(archive, "blobs"), { mode: 0o700 });
    for (const file of sourceManifest.files) await copyVerified(source, archive, file);
    const destinationDatabase = new DatabaseSync(join(archive, vaultDatabaseName), { enableForeignKeyConstraints: true });
    try { compactBackup(destinationDatabase, capturedAtMs); }
    finally { destinationDatabase.close(); }
    await flushFile(join(archive, vaultDatabaseName));
    const manifest = await makeManifest(archive, inventory, capturedAtMs);
    const file = await open(join(archive, manifestName), "wx", 0o600);
    try { await file.writeFile(`${JSON.stringify(manifest, null, 2)}\n`); await file.sync(); }
    finally { await file.close(); }
    await syncDirectory(join(archive, "blobs"));
    await syncDirectory(archive);
    await syncDirectory(dirname(archive));
    const verified = await verifyBackup(archive);
    created = false;
    database.prepare("UPDATE vault SET last_backup_at = ?").run(capturedAtMs);
    return verified;
  } catch (error) {
    if (created) await rm(archive, { recursive: true, force: true });
    throw error;
  } finally { database?.close(); release(); }
}

function parseManifest(value: unknown): Manifest {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Invalid backup manifest");
  const data = value as Record<string, unknown>;
  if (data.format !== 1 || !isId(data.vaultId) || !isId(data.generation) || typeof data.revision !== "number" ||
    !Number.isSafeInteger(data.revision) || data.revision < 0 || typeof data.capturedAtMs !== "number" ||
    !Number.isSafeInteger(data.capturedAtMs) || data.capturedAtMs < 0 || !Array.isArray(data.files) || Object.keys(data).length !== 6) throw new Error("Invalid backup manifest");
  const files: ArchiveFile[] = data.files.map((file: unknown) => {
    if (!file || typeof file !== "object" || Array.isArray(file)) throw new Error("Invalid backup file entry");
    const entry = file as Record<string, unknown>;
    if (typeof entry.path !== "string" || (entry.path !== vaultDatabaseName && !(entry.path.startsWith("blobs/") && isId(entry.path.slice(6)))) ||
      typeof entry.bytes !== "number" || !Number.isSafeInteger(entry.bytes) || entry.bytes < 1 || typeof entry.sha256 !== "string" ||
      !/^[a-f0-9]{64}$/.test(entry.sha256) || Object.keys(entry).length !== 3) throw new Error("Invalid backup file entry");
    return { path: entry.path, bytes: entry.bytes, sha256: entry.sha256 };
  });
  return { format: 1, capturedAtMs: data.capturedAtMs, vaultId: data.vaultId, generation: data.generation, revision: data.revision, files };
}

async function loadManifest(directory: string): Promise<Manifest> {
  const path = join(directory, manifestName);
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = await file.stat();
    if (!stat.isFile() || stat.size > 32 * 1024 * 1024) throw new Error("Backup manifest is oversized or unavailable");
    return parseManifest(JSON.parse(await file.readFile("utf8")));
  } finally { await file.close(); }
}

function summary(inventory: VaultInventory): VerifiedInventory {
  return { vaultId: inventory.vaultId, generation: inventory.generation, vaultRevision: inventory.vaultRevision,
    fileVersions: inventory.fileVersions, ciphertextDigestById: Object.fromEntries(inventory.blobs.map(({ id, digest }) => [id, digest])) };
}

export async function verifyBackup(archive: string): Promise<VerifiedInventory> {
  await checkDirectories(archive);
  const entries = (await readdir(archive)).sort();
  if (entries.length !== 3 || entries[0] !== "blobs" || entries[1] !== manifestName || entries[2] !== vaultDatabaseName) {
    throw new Error("Backup directory contains files outside the archive format");
  }
  const manifest = await loadManifest(archive);
  const metadata = manifest.files[0];
  if (!metadata || metadata.path !== vaultDatabaseName || JSON.stringify(await hashFile(archive, vaultDatabaseName)) !== JSON.stringify(metadata)) {
    throw new Error("Backup metadata checksum failed");
  }
  const database = new DatabaseSync(join(archive, vaultDatabaseName), { readOnly: true, enableForeignKeyConstraints: true });
  try {
    const inventory = loadInventory(database);
    const actual = await makeManifest(archive, inventory, manifest.capturedAtMs);
    if (JSON.stringify(actual) !== JSON.stringify(manifest)) throw new Error("Backup manifest does not match the vault inventory");
    return summary(inventory);
  } finally { database.close(); }
}

export async function verifyVault(directory: string): Promise<VerifiedInventory> {
  await checkDirectories(directory);
  const release = lockStorage(directory);
  try {
    await hashFile(directory, vaultDatabaseName);
    const database = new DatabaseSync(join(directory, vaultDatabaseName), { readOnly: true, enableForeignKeyConstraints: true });
    try {
      const inventory = loadInventory(database);
      await makeManifest(directory, inventory, 0);
      return summary(inventory);
    } finally { database.close(); }
  } finally { release(); }
}

export async function restoreVault(archivePath: string, destinationPath: string): Promise<VerifiedInventory> {
  const archive = await realpath(archivePath);
  const candidate = resolve(destinationPath);
  const destination = join(await realpath(dirname(candidate)), basename(candidate));
  ensureSeparate(archive, destination);
  const verified = await verifyBackup(archive);
  const manifest = await loadManifest(archive);
  if (verified.vaultId !== manifest.vaultId || verified.generation !== manifest.generation || verified.vaultRevision !== manifest.revision) {
    throw new Error("The backup changed during restore");
  }
  await mkdir(destination, { mode: 0o700 });
  let release: (() => void) | undefined;
  try {
    release = lockStorage(destination);
    await mkdir(join(destination, "blobs"), { mode: 0o700 });
    const temporary = `${vaultDatabaseName}.restoring`;
    for (const file of manifest.files) await copyVerified(archive, destination, file, file.path === vaultDatabaseName ? temporary : file.path);
    const database = new DatabaseSync(join(destination, temporary), { enableForeignKeyConstraints: true });
    let result: VaultInventory;
    try {
      database.exec("BEGIN IMMEDIATE");
      database.prepare("UPDATE vault SET generation = ?").run(crypto.randomUUID());
      database.exec(`DELETE FROM snapshots; DELETE FROM cursors; DELETE FROM invitations; UPDATE devices SET observed_revision = NULL;
        UPDATE operations SET result = NULL; COMMIT;`);
      result = loadInventory(database);
      checkpoint(database);
    } finally { database.close(); }
    const restored = summary(result);
    if (restored.vaultId !== verified.vaultId || restored.vaultRevision !== verified.vaultRevision || restored.generation === verified.generation ||
      JSON.stringify(restored.ciphertextDigestById) !== JSON.stringify(verified.ciphertextDigestById) ||
      JSON.stringify(restored.fileVersions) !== JSON.stringify(verified.fileVersions)) throw new Error("Restored metadata differs from verified backup history");
    await flushFile(join(destination, temporary));
    await syncDirectory(join(destination, "blobs"));
    await rename(join(destination, temporary), join(destination, vaultDatabaseName));
    await syncDirectory(destination);
    await syncDirectory(dirname(destination));
    return restored;
  } catch (error) {
    release?.();
    release = undefined;
    await rm(destination, { recursive: true, force: true });
    throw error;
  } finally { release?.(); }
}

export async function revokeStoredDevice(directory: string, deviceId: string): Promise<void> {
  if (!isId(deviceId)) throw new Error("Invalid device ID");
  await checkDirectories(directory);
  const release = lockStorage(directory);
  try {
    const path = join(directory, vaultDatabaseName);
    if (!(await lstat(path)).isFile()) throw new Error("Vault database is unavailable");
    const database = new DatabaseSync(path);
    try {
      const updated = database.prepare("UPDATE devices SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?").run(Date.now(), deviceId);
      if (updated.changes !== 1) throw new Error("Unknown device ID");
    } finally { database.close(); }
  } finally { release(); }
}
