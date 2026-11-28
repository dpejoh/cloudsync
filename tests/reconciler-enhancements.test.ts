import assert from "node:assert/strict";
import { test } from "node:test";
import { VaultApi } from "../src/client/api.ts";
import { VaultCrypto, contentDigest } from "../src/client/crypto.ts";
import { DurableJournal } from "../src/client/journal.ts";
import type { Bytes, JournalStorage } from "../src/client/journal.ts";
import { PortablePaths } from "../src/client/paths.ts";
import { Reconciler } from "../src/client/reconcile.ts";
import type { FileStat, LocalResult, LocalVault } from "../src/client/vault.ts";
import { endpoints } from "../src/protocol/v1.ts";
import { parseInvitationResponse, parseRedeemResponse } from "../src/protocol/validation.ts";
import { openService } from "./fixtures/node-service.ts";
import { FakeClock, request } from "./fixtures/protocol.ts";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

class MemoryJournal implements JournalStorage {
  #meta: Bytes | null = null;
  readonly blobs = new Map<string, Bytes>();

  async read(): Promise<Bytes | null> { return this.#meta?.slice() ?? null; }
  async replace(bytes: Bytes): Promise<void> { this.#meta = bytes.slice(); }
  async readBlob(id: string): Promise<Bytes | null> { return this.blobs.get(id)?.slice() ?? null; }
  async writeBlob(id: string, bytes: Bytes): Promise<void> { this.blobs.set(id, bytes.slice()); }
  async pruneBlobs(keep: ReadonlySet<string>): Promise<void> {
    for (const id of [...this.blobs.keys()]) if (!keep.has(id)) this.blobs.delete(id);
  }
}

class InstrumentedVault implements LocalVault {
  readonly files = new Map<string, { bytes: Bytes; mtimeMs: number }>();
  listCount = 0;
  readCount = 0;
  statCount = 0;
  safeReplacement = true;

  write(path: string, bytes: Bytes, mtimeMs = Date.now()): void {
    this.files.set(path, { bytes: bytes.slice(), mtimeMs });
  }

  async list(): Promise<string[]> { this.listCount++; return [...this.files.keys()]; }

  async stat(path: string): Promise<FileStat | null> {
    this.statCount++;
    const item = this.files.get(path);
    return item ? { size: item.bytes.byteLength, mtimeMs: item.mtimeMs } : null;
  }

  async size(path: string): Promise<number | null> {
    const item = this.files.get(path);
    return item ? item.bytes.byteLength : null;
  }

  async read(path: string): Promise<Bytes | null> {
    this.readCount++;
    return this.files.get(path)?.bytes.slice() ?? null;
  }

  async createExclusive(path: string, bytes: Bytes): Promise<LocalResult> {
    if (this.files.has(path)) return "changed";
    this.files.set(path, { bytes: bytes.slice(), mtimeMs: Date.now() });
    return "applied";
  }

  async replaceIfUnchanged(path: string, expectedDigest: string, bytes: Bytes): Promise<LocalResult> {
    if (!this.safeReplacement) return "unsupported";
    const current = this.files.get(path);
    if (!current || await contentDigest(current.bytes) !== expectedDigest) return "changed";
    this.files.set(path, { bytes: bytes.slice(), mtimeMs: Date.now() });
    return "applied";
  }

  async removeIfUnchanged(path: string, expectedDigest: string): Promise<LocalResult> {
    if (!this.safeReplacement) return "unsupported";
    const current = this.files.get(path);
    if (!current || await contentDigest(current.bytes) !== expectedDigest) return "changed";
    this.files.delete(path);
    return "applied";
  }
}

async function createDevice(service: Awaited<ReturnType<typeof openService>>, vaultKey: Bytes, first: boolean, clock: FakeClock) {
  const issue = await service.fetch(request(endpoints.invitations, { method: "POST", credential: service.ownerCredential }));
  const { invitation } = parseInvitationResponse(await issue.json());
  const redeem = await service.fetch(request(endpoints.redeem, { method: "POST", body: { invitation } }));
  const enrolled = parseRedeemResponse(await redeem.json());
  const paths = new PortablePaths();
  const vaultCrypto = await VaultCrypto.importKey(enrolled.vaultId, vaultKey, paths);
  const api = new VaultApi("https://cloudsync.test", enrolled.deviceCredential, (req) => service.fetch(req));
  await api.confirmKey(await vaultCrypto.bootstrapProof(), first);
  const vault = new InstrumentedVault();
  const storage = new MemoryJournal();
  const journal = new DurableJournal(storage);
  const engine = new Reconciler({ api, crypto: vaultCrypto, journal, vault, paths, now: clock.now });
  return { engine, vault, journal, storage };
}

test("stat cache avoids re-reading unchanged files on fast syncs and scales linearly on batch uploads", async (t) => {
  const clock = new FakeClock();
  const service = await openService({ clock, requestsPerMinute: 10_000 });
  t.after(() => service.close());
  const vaultKey = VaultCrypto.generateKey();
  const left = await createDevice(service, vaultKey, true, clock);
  const right = await createDevice(service, vaultKey, false, clock);

  const count = 40;
  for (let index = 0; index < count; index++) {
    left.vault.write(`notes/note-${index}.md`, encoder.encode(`body ${index}`), 1000 + index);
  }
  left.vault.listCount = 0;
  await left.engine.sync({ fullScan: true });
  // Linear O(N) scan: vault.list() is called once per batch sync, not once per uploaded file!
  assert.equal(left.vault.listCount, 1, `Expected 1 vault.list() call for batch upload, got ${left.vault.listCount}`);
  assert.ok(left.vault.readCount <= count * 2, `Expected linear reads, got ${left.vault.readCount}`);

  left.vault.readCount = 0;
  await left.engine.sync({ fullScan: false });
  assert.equal(left.vault.readCount, 0, "Idle fast sync should not read unchanged files");

  // Edit a single file with the same mtime/size and mark it dirty (simulating Obsidian modify event).
  left.vault.write("notes/note-5.md", encoder.encode("BODY 5"), 1005);
  left.engine.markDirty("notes/note-5.md");
  left.vault.readCount = 0;
  await left.engine.sync({ fullScan: false });
  assert.equal(left.vault.readCount, 1, "Dirty fast sync should read only the changed file");

  // Silent same-mtime same-size edit without event is caught by fullScan.
  left.vault.write("notes/note-6.md", encoder.encode("BODY 6"), 1006);
  await left.engine.sync({ fullScan: true });

  await right.engine.sync({ fullScan: true });
  assert.equal(decoder.decode(right.vault.files.get("notes/note-5.md")!.bytes), "BODY 5");
  assert.equal(decoder.decode(right.vault.files.get("notes/note-6.md")!.bytes), "BODY 6");
});

test("missing local files, held files, and resolved issues can be inspected and reconciled explicitly", async (t) => {
  const clock = new FakeClock();
  const service = await openService({ clock, requestsPerMinute: 10_000 });
  t.after(() => service.close());
  const vaultKey = VaultCrypto.generateKey();
  const left = await createDevice(service, vaultKey, true, clock);
  const right = await createDevice(service, vaultKey, false, clock);

  left.vault.write("keep.md", encoder.encode("hello"));
  left.vault.write("gone.md", encoder.encode("will vanish"));
  await left.engine.sync();
  await right.engine.sync();

  // Delete locally without emitting an intent (e.g. while locked or external delete).
  right.vault.files.delete("keep.md");
  right.vault.files.delete("gone.md");
  await right.engine.sync();
  const missing = await right.engine.missingLocalFiles();
  assert.deepEqual(missing.map(({ path }) => path), ["gone.md", "keep.md"]);

  // Re-download keep.md and explicitly delete gone.md from cloud.
  const keepItem = missing.find(({ path }) => path === "keep.md")!;
  await right.engine.redownloadFile(keepItem.fileId);
  assert.equal(decoder.decode(right.vault.files.get("keep.md")!.bytes), "hello");

  await right.engine.observe({ kind: "delete", path: "gone.md" });
  await right.engine.sync();
  await left.engine.sync();
  assert.equal(left.vault.files.has("gone.md"), false);
  assert.deepEqual(await right.engine.missingLocalFiles(), []);

  // Simulate an unsupported binary replacement leaving a held file + conflict issue, then resume and dismiss.
  right.vault.safeReplacement = false;
  left.vault.write("keep.md", encoder.encode("v2"));
  await left.engine.sync();
  await right.engine.sync();
  const stateBefore = await right.journal.read();
  assert.equal(stateBefore.heads[keepItem.fileId]?.held, true);
  assert.ok(stateBefore.issueList.some(({ kind }) => kind === "conflict"));

  right.vault.safeReplacement = true;
  right.vault.write("keep.md", encoder.encode("v3 manual merge"));
  await right.engine.resumeHeldFile(keepItem.fileId);
  await right.engine.dismissIssues();
  await right.engine.sync();
  await left.engine.sync();
  assert.equal(decoder.decode(left.vault.files.get("keep.md")!.bytes), "v3 manual merge");
  assert.equal((await right.journal.read()).issueList.length, 0);
});

test("reconciler caches limits and skips redundant changes polls on clean live pushes while recovering on conflict", async (t) => {
  const clock = new FakeClock();
  const service = await openService({ clock, requestsPerMinute: 10_000 });
  t.after(() => service.close());
  const vaultKey = VaultCrypto.generateKey();

  const counts = { limits: 0, changes: 0, commits: 0, blobs: 0 };
  const makeInstrumentedDevice = async (first: boolean) => {
    const issue = await service.fetch(request(endpoints.invitations, { method: "POST", credential: service.ownerCredential }));
    const { invitation } = parseInvitationResponse(await issue.json());
    const redeem = await service.fetch(request(endpoints.redeem, { method: "POST", body: { invitation } }));
    const enrolled = parseRedeemResponse(await redeem.json());
    const paths = new PortablePaths();
    const vaultCrypto = await VaultCrypto.importKey(enrolled.vaultId, vaultKey, paths);
    const api = new VaultApi("https://cloudsync.test", enrolled.deviceCredential, (req) => {
      const path = new URL(req.url).pathname;
      if (path.endsWith("/limits")) counts.limits++;
      else if (path.endsWith("/changes")) counts.changes++;
      else if (path.endsWith("/commits")) counts.commits++;
      else if (path.includes("/blobs/")) counts.blobs++;
      return service.fetch(req);
    });
    await api.confirmKey(await vaultCrypto.bootstrapProof(), first);
    const vault = new InstrumentedVault();
    const journal = new DurableJournal(new MemoryJournal());
    const engine = new Reconciler({
      api,
      crypto: vaultCrypto,
      journal,
      vault,
      paths,
      now: clock.now,
      cacheLimitsMs: 30 * 60_000,
    });
    return { engine, vault, journal };
  };

  const left = await makeInstrumentedDevice(true);
  const right = await makeInstrumentedDevice(false);

  left.vault.write("note.md", encoder.encode("v1"), 1000);
  await left.engine.sync({ fullScan: true });
  await right.engine.sync({ fullScan: true });

  // Clean local push with skipCatchUp: true -> only PUT blob + POST commit (0 /limits, 0 /changes!).
  counts.limits = 0;
  counts.changes = 0;
  counts.commits = 0;
  counts.blobs = 0;
  left.vault.write("note.md", encoder.encode("v2"), 2000);
  left.engine.markDirty("note.md");
  await left.engine.sync({ fullScan: false, skipCatchUp: true });
  assert.equal(counts.limits, 0, "Expected /limits to be served from cache");
  assert.equal(counts.changes, 0, "Expected /changes to be skipped on clean live push");
  assert.equal(counts.blobs, 1);
  assert.equal(counts.commits, 1);

  // If right commits concurrently while left thinks it is clean, left's skipCatchUp push gets 409 and automatically catches up.
  right.vault.write("other.md", encoder.encode("from right"), 3000);
  right.engine.markDirty("other.md");
  await right.engine.sync({ fullScan: false });

  counts.changes = 0;
  left.vault.write("note.md", encoder.encode("v3"), 4000);
  left.engine.markDirty("note.md");
  await left.engine.sync({ fullScan: false, skipCatchUp: true });
  assert.ok(counts.changes >= 1, "Conflict must trigger catch-up automatically");
  assert.equal(decoder.decode(left.vault.files.get("other.md")!.bytes), "from right");
});
