import { cp, mkdtemp, open, readFile, rename, rm } from "node:fs/promises";
import type { Server } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { VaultApi } from "../../src/client/api.ts";
import type { ApplyPoint } from "../../src/client/apply.ts";
import { VaultCrypto, contentDigest } from "../../src/client/crypto.ts";
import { DurableJournal } from "../../src/client/journal.ts";
import type { Bytes, JournalStorage } from "../../src/client/journal.ts";
import { PortablePaths } from "../../src/client/paths.ts";
import { Reconciler } from "../../src/client/reconcile.ts";
import type { LocalResult, LocalVault } from "../../src/client/vault.ts";
import { endpoints } from "../../src/protocol/v1.ts";
import type { ChangePage, SnapshotPage } from "../../src/protocol/v1.ts";
import { parseInvitationResponse, parseRedeemResponse } from "../../src/protocol/validation.ts";
import { syncDirectory } from "../../src/server/node/disk-blobs.ts";
import { createHttpServer, listen } from "../../src/server/node/http.ts";
import { openStores, provisionOwner } from "../../src/server/node/runtime.ts";
import { backupVault, restoreVault, verifyBackup, verifyVault } from "../../src/server/node/operator.ts";
import { lockStorage } from "../../src/server/node/storage-lock.ts";
import type { SqliteVaultStore } from "../../src/server/node/sqlite-vault.ts";
import { ProtocolService } from "../../src/server/service.ts";
import { createRecoveryKit, openRecoveryKit } from "../../src/plugin/key-wrap.ts";
import type { OpenClients, TestDevice } from "./client.ts";
import type { OpenOperator, VerifiedBackup } from "./operator.ts";
import { request, testTag } from "./protocol.ts";

class SyntheticVault implements LocalVault {
  readonly files = new Map<string, Bytes>();
  omitted = new Set<string>();
  beforeReplace: (() => Promise<void>) | undefined;
  beforeConflictCreate: ((path: string) => Promise<void>) | undefined;
  safeReplacement = true;

  async list(): Promise<string[]> {
    const included = [...this.files.keys()].filter((path) => !this.omitted.has(path));
    this.omitted.clear();
    return included;
  }

  async read(path: string): Promise<Bytes | null> {
    return this.files.get(path)?.slice() ?? null;
  }

  async createExclusive(path: string, bytes: Bytes): Promise<LocalResult> {
    if (path.includes("CloudSync conflict") && this.beforeConflictCreate) {
      const hook = this.beforeConflictCreate;
      this.beforeConflictCreate = undefined;
      await hook(path);
    }
    if (this.files.has(path)) return "changed";
    this.files.set(path, bytes.slice());
    return "applied";
  }

  async replaceIfUnchanged(path: string, expectedDigest: string, bytes: Bytes): Promise<LocalResult> {
    if (!this.safeReplacement) return "unsupported";
    const hook = this.beforeReplace;
    this.beforeReplace = undefined;
    await hook?.();
    const current = this.files.get(path);
    if (!current || await contentDigest(current) !== expectedDigest || this.files.get(path) !== current) return "changed";
    this.files.set(path, bytes.slice());
    return "applied";
  }

  async removeIfUnchanged(path: string, expectedDigest: string): Promise<LocalResult> {
    if (!this.safeReplacement) return "unsupported";
    const current = this.files.get(path);
    if (!current || await contentDigest(current) !== expectedDigest || this.files.get(path) !== current) return "changed";
    this.files.delete(path);
    return "applied";
  }
}

class DiskJournal implements JournalStorage {
  readonly #path: string;

  constructor(path: string) {
    this.#path = path;
  }

  async read(): Promise<Bytes | null> {
    try {
      return new Uint8Array(await readFile(this.#path));
    } catch (error) {
      if (error instanceof Error && "code" in error && error.code === "ENOENT") return null;
      throw error;
    }
  }

  async replace(bytes: Bytes): Promise<void> {
    const temporary = `${this.#path}.${crypto.randomUUID()}.tmp`;
    const file = await open(temporary, "wx", 0o600);
    try {
      try {
        await file.writeFile(bytes);
        await file.sync();
      } finally {
        await file.close();
      }
      await rename(temporary, this.#path);
      await syncDirectory(dirname(this.#path));
    } finally {
      await rm(temporary, { force: true });
    }
  }
}

function stopServer(server: Server): Promise<void> {
  return new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
}

type Tamper = Parameters<TestDevice["tamperNextIncoming"]>[0];

function alterDescriptor(value: string): string {
  return (value.startsWith("A") ? "B" : "A") + value.slice(1);
}

async function openReferenceClients({ clock, pageSize }: Parameters<OpenClients>[0]) {
  const directory = await mkdtemp(join(tmpdir(), "cloudsync-client-"));
  let currentDirectory = join(directory, "service");
  const vaultKey = VaultCrypto.generateKey();
  let active: { vault: SqliteVaultStore; server: Server; origin: string; release: () => void } | undefined;
  const backups = new Set<string>();

  const start = async () => {
    const release = lockStorage(currentDirectory);
    const stores = await openStores(currentDirectory).catch((error: unknown) => { release(); throw error; });
    try {
      const service = new ProtocolService({ ...stores, now: clock.now, requestsPerMinute: 10_000 });
      const server = createHttpServer(service);
      const port = await listen(server, "127.0.0.1", 0);
      active = { vault: stores.vault, server, origin: `http://127.0.0.1:${port}`, release };
    } catch (error) {
      stores.vault.close();
      release();
      throw error;
    }
  };
  const stop = async () => {
    if (!active) return;
    const { vault, server, release } = active;
    active = undefined;
    try { await stopServer(server); } finally { try { vault.close(); } finally { release(); } }
  };
  const send = async (original: Request): Promise<Response> => {
    if (!active) throw new Error("Fixture service is stopped");
    const url = new URL(original.url);
    return fetch(new Request(new URL(url.pathname + url.search, active.origin), original));
  };

  try {
    const { ownerCredential, vaultId } = await provisionOwner(currentDirectory);
    await start();
    const paths = new PortablePaths();
    const encryption = await VaultCrypto.importKey(vaultId, vaultKey, paths);
    let observer: VaultApi | undefined;

    const addDevice = async (suppliedKey = vaultKey): Promise<TestDevice> => {
        const issue = await send(request(endpoints.invitations, { method: "POST", credential: ownerCredential }));
        const { invitation } = parseInvitationResponse(await issue.json());
        const redeem = await send(request(endpoints.redeem, { method: "POST", body: { invitation } }));
        const device = parseRedeemResponse(await redeem.json());
        const deviceEncryption = await VaultCrypto.importKey(vaultId, suppliedKey, paths);
        const local = new SyntheticVault();
        const journalName = join(directory, `${device.deviceId}.journal`);
        let tamper: Tamper | undefined;
        let interruption: { point: ApplyPoint; occurrence: number } | undefined;

        const transport = async (incoming: Request): Promise<Response> => {
          const response = await send(incoming);
          const path = new URL(incoming.url).pathname;
          if (!tamper || !response.ok) return response;
          if (tamper === "lose_commit_response") {
            if (path !== endpoints.commits) return response;
            tamper = undefined;
            await response.arrayBuffer();
            throw new Error("Synthetic lost commit response");
          }
          if (tamper === "corrupt_snapshot_descriptor") {
            if (path !== endpoints.snapshot) return response;
            tamper = undefined;
            const page = await response.json() as SnapshotPage;
            const version = page.files.at(-1);
            if (!version) throw new Error("Synthetic tampering requires a snapshot entry");
            version.encryptedDescriptor = alterDescriptor(version.encryptedDescriptor);
            return Response.json(page);
          }
          if (tamper === "corrupt_chunk") {
            if (!path.startsWith("/v1/vault/blobs/") || incoming.method !== "GET") return response;
            tamper = undefined;
            const bytes = new Uint8Array(await response.arrayBuffer());
            bytes[0] = (bytes[0] ?? 0) ^ 1;
            return new Response(bytes, { headers: { "content-type": "application/octet-stream" } });
          }
          if (path !== endpoints.changes) return response;
          const type = tamper;
          tamper = undefined;
          if (type === "malformed_change_page") {
            await response.arrayBuffer();
            return Response.json({ broken: true });
          }
          if (type === "unavailable_changes") {
            await response.arrayBuffer();
            return Response.json({ error: "unavailable" }, { status: 503 });
          }
          const page = await response.json() as ChangePage;
          const version = page.changes[0];
          if (!version) throw new Error("Synthetic tampering requires a change");
          if (type === "alter_path_tag") version.pathTag = testTag(55);
          if (type === "swap_chunks") version.blobs.reverse();
          if (type === "forge_tombstone") version.encryptedDescriptor = alterDescriptor(version.encryptedDescriptor);
          return Response.json(page);
        };

        const api = new VaultApi("https://cloudsync.test", device.deviceCredential, transport);
        await api.confirmKey(await deviceEncryption.bootstrapProof(), observer === undefined);
        const createEngine = () => {
          const journal = new DurableJournal(new DiskJournal(journalName));
          const engine = new Reconciler({ api, journal, vault: local, paths, crypto: deviceEncryption, now: clock.now,
            ...(pageSize === undefined ? {} : { pageSize }), interrupt(point) {
              if (interruption?.point !== point || --interruption.occurrence !== 0) return;
              interruption = undefined;
              throw new Error("Synthetic interrupted application");
            } });
          return { journal, engine };
        };
        let session = createEngine();
        observer ??= new VaultApi("https://cloudsync.test", device.deviceCredential, send);

        return {
          async write(path, bytes) {
            local.files.set(path, new Uint8Array(bytes));
          },
          async rename(path, destination) {
            const bytes = local.files.get(path);
            if (!bytes || local.files.has(destination)) throw new Error("Invalid synthetic rename");
            local.files.set(destination, bytes);
            local.files.delete(path);
            await session.engine.observe({ kind: "rename", path, destination });
          },
          async remove(path, options) {
            local.files.delete(path);
            if (options?.emitEvent !== false) await session.engine.observe({ kind: "delete", path });
          },
          restore: (path, fromRevision) => session.engine.observe({ kind: "restore", path, fromRevision }),
          confirmRecovery: () => session.engine.confirmRecovery(),
          sync: () => session.engine.sync(),
          async restart() { session = createEngine(); },
          async files() { return [...local.files].map(([path, bytes]) => ({ path, bytes: bytes.slice() })); },
          async issues() { return (await session.journal.read()).issueList; },
          async checkpoint() { return (await session.journal.read()).checkpoint; },
          async pendingLocalApply() { return (await session.journal.read()).incoming !== null; },
          omitFromNextListing(paths) { local.omitted = new Set(paths); },
          beforeReplacement(action) { local.beforeReplace = action; },
          beforeConflictWrite(action) { local.beforeConflictCreate = action; },
          setSafeReplacement(available) { local.safeReplacement = available; },
          interruptNextApply(point, occurrence = 1) { interruption = { point, occurrence }; },
          tamperNextIncoming(kind) { tamper = kind; },
        };
    };
    return {
      addDevice,
      async history() {
        if (!observer) throw new Error("No enrolled device");
        const changes = [];
        let page = await observer.changes({ afterRevision: 0 });
        for (;;) {
          for (const version of page.changes) {
            const decoded = await encryption.authenticate(version);
            changes.push({ path: decoded.path, fileId: version.fileId, revision: version.revision, kind: version.kind });
          }
          if (page.nextCursor === null) return changes;
          page = await observer.changes({ cursor: page.nextCursor });
        }
      },
      async remoteRevision() {
        if (!observer) throw new Error("No enrolled device");
        return (await observer.snapshot(null)).revision;
      },
      async backup() {
        await stop();
        const path = join(directory, `backup-${crypto.randomUUID()}`);
        await cp(currentDirectory, path, { recursive: true });
        backups.add(path);
        await start();
        return path;
      },
      async restoreBackup(backup: unknown, generation: "same" | "new") {
        if (typeof backup !== "string" || !backups.has(backup)) throw new Error("Unknown synthetic backup");
        await stop();
        await rm(currentDirectory, { recursive: true });
        await cp(backup, currentDirectory, { recursive: true });
        if (generation === "new") {
          const database = new DatabaseSync(join(currentDirectory, "vault.sqlite"));
          try {
            database.prepare("UPDATE vault SET generation = ?").run(crypto.randomUUID());
            database.exec("DELETE FROM snapshots; DELETE FROM cursors; DELETE FROM operations;");
          } finally { database.close(); }
        }
        await start();
      },
      async exportIndependentRecoveryKit() {
        return createRecoveryKit(vaultId, vaultKey, "synthetic standalone recovery passphrase");
      },
      async stopAndBackUp() {
        await stop();
        const archive = join(directory, `operator-backup-${crypto.randomUUID()}`);
        await backupVault(currentDirectory, archive, clock.now());
        return archive;
      },
      restartOriginalService: start,
      async restoreIntoCleanInstance(archive: string) {
        await stop();
        const restored = join(directory, `operator-restored-${crypto.randomUUID()}`);
        await restoreVault(archive, restored);
        currentDirectory = restored;
      },
      async verifyRestoredInstance() { return verifyVault(currentDirectory); },
      async enrollOnRestore(recoveryKit: string) {
        const restored = await openRecoveryKit(recoveryKit, "synthetic standalone recovery passphrase");
        if (restored.vaultId !== vaultId) throw new Error("Unexpected restored vault identity");
        await start();
        return addDevice(restored.key);
      },
      async close() { await stop(); await rm(directory, { recursive: true, force: true }); },
    };
  } catch (error) {
    await stop();
    await rm(directory, { recursive: true, force: true });
    throw error;
  }
}

export const openClients: OpenClients = openReferenceClients;

function retainedInventory(inventory: VerifiedBackup): VerifiedBackup {
  const { vaultRevision, ciphertextDigestById, fileVersions } = inventory;
  return { vaultRevision, ciphertextDigestById, fileVersions };
}

export const openOperator: OpenOperator = async (options) => {
  const fixture = await openReferenceClients(options);
  return {
    addInitialDevice: () => fixture.addDevice(),
    exportIndependentRecoveryKit: fixture.exportIndependentRecoveryKit,
    stopAndBackUp: fixture.stopAndBackUp,
    async verifyBackup(archive) {
      if (typeof archive !== "string") throw new Error("Expected a real backup directory");
      return retainedInventory(await verifyBackup(archive));
    },
    restartOriginalService: fixture.restartOriginalService,
    async restoreIntoCleanInstance(archive) {
      if (typeof archive !== "string") throw new Error("Expected a real backup directory");
      await fixture.restoreIntoCleanInstance(archive);
    },
    async verifyRestoredInstance() { return retainedInventory(await fixture.verifyRestoredInstance()); },
    async enrollOnRestore(recoveryKit) {
      if (typeof recoveryKit !== "string") throw new Error("Expected a wrapped recovery kit");
      return fixture.enrollOnRestore(recoveryKit);
    },
    close: fixture.close,
  };
};
