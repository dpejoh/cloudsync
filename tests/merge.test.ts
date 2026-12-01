import assert from "node:assert/strict";
import test from "node:test";
import { sha256 } from "@noble/hashes/sha2.js";
import { VaultApi, redeemDevice } from "../src/client/api.ts";
import { VaultCrypto, base64url } from "../src/client/crypto.ts";
import { DurableJournal } from "../src/client/journal.ts";
import type { Bytes, JournalStorage } from "../src/client/journal.ts";
import { isAutoMergeablePath, merge3 } from "../src/client/merge.ts";
import { PortablePaths } from "../src/client/paths.ts";
import { Reconciler } from "../src/client/reconcile.ts";
import type { LocalResult, LocalVault } from "../src/client/vault.ts";
import { FakeClock } from "./fixtures/protocol.ts";
import { openService } from "./fixtures/node-service.ts";

class MemoryJournalStorage implements JournalStorage {
  #data: Bytes | null = null;
  async read(): Promise<Bytes | null> { return this.#data ? this.#data.slice() : null; }
  async replace(bytes: Bytes): Promise<void> { this.#data = bytes.slice(); }
}

class MemoryVault implements LocalVault {
  readonly #files = new Map<string, Bytes>();
  writeText(path: string, text: string): void { this.#files.set(path, new TextEncoder().encode(text)); }
  readText(path: string): string | null { const b = this.#files.get(path); return b ? new TextDecoder().decode(b) : null; }
  async list(): Promise<string[]> { return [...this.#files.keys()]; }
  async read(path: string): Promise<Bytes | null> { const b = this.#files.get(path); return b ? b.slice() : null; }
  async size(path: string): Promise<number | null> { const b = this.#files.get(path); return b ? b.byteLength : null; }
  async createExclusive(path: string, bytes: Bytes): Promise<LocalResult> {
    if (this.#files.has(path)) return "changed";
    this.#files.set(path, bytes.slice());
    return "applied";
  }
  async replaceIfUnchanged(path: string, expectedDigest: string, bytes: Bytes): Promise<LocalResult> {
    const cur = this.#files.get(path);
    if (!cur || base64url(sha256(cur)) !== expectedDigest) return "changed";
    this.#files.set(path, bytes.slice());
    return "applied";
  }
  async removeIfUnchanged(path: string, expectedDigest: string): Promise<LocalResult> {
    const cur = this.#files.get(path);
    if (!cur || base64url(sha256(cur)) !== expectedDigest) return "changed";
    this.#files.delete(path);
    return "applied";
  }
}

test("merge3 cleanly merges non-overlapping edits and flags overlapping edits with conflict markers", () => {
  const base = "Title\n\nSection A\nline 1\n\nSection B\nline 2\n";
  const local = "Title (edited on PC)\n\nSection A\nline 1\n\nSection B\nline 2\n";
  const remote = "Title\n\nSection A\nline 1\n\nSection B\nline 2 (edited on Phone)\n";

  const clean = merge3(base, local, remote);
  assert.equal(clean.kind, "merged");
  assert.equal(clean.text, "Title (edited on PC)\n\nSection A\nline 1\n\nSection B\nline 2 (edited on Phone)\n");

  const overlapLocal = "Title\n\nSection A\nPC version\n\nSection B\nline 2\n";
  const overlapRemote = "Title\n\nSection A\nPhone version\n\nSection B\nline 2\n";
  const conflict = merge3(base, overlapLocal, overlapRemote);
  assert.equal(conflict.kind, "conflict");
  assert.equal(conflict.conflictCount, 1);
  assert.ok(conflict.markedText.includes("<<<<<<< Local"));
  assert.ok(conflict.markedText.includes("PC version"));
  assert.ok(conflict.markedText.includes("Phone version"));

  assert.equal(isAutoMergeablePath("notes/daily.md"), true);
  assert.equal(isAutoMergeablePath("board.canvas"), false);
  assert.equal(isAutoMergeablePath("photo.png"), false);
});

test("Reconciler auto-merges non-overlapping offline Markdown edits with zero conflict copies and still preserves overlapping conflicts safely", async (t) => {
  const clock = new FakeClock();
  const fixture = await openService({ clock });
  t.after(() => fixture.close());

  const origin = "https://merge.local.test";
  const owner = new VaultApi(origin, fixture.ownerCredential, fixture.fetch);
  const invA = await owner.issueInvitation();
  const invB = await owner.issueInvitation();
  const devA = await redeemDevice(origin, invA.invitation, fixture.fetch, "PC");
  const devB = await redeemDevice(origin, invB.invitation, fixture.fetch, "Phone");

  const key = VaultCrypto.generateKey();
  const paths = new PortablePaths();
  const cryptoA = await VaultCrypto.importKey(devA.vaultId, key, paths);
  const cryptoB = await VaultCrypto.importKey(devB.vaultId, key, paths);
  const apiA = new VaultApi(origin, devA.deviceCredential, fixture.fetch);
  const apiB = new VaultApi(origin, devB.deviceCredential, fixture.fetch);
  await apiA.confirmKey(await cryptoA.bootstrapProof(), true);
  await apiB.confirmKey(await cryptoB.bootstrapProof(), false);

  const vaultA = new MemoryVault();
  const vaultB = new MemoryVault();
  const engineA = new Reconciler({
    api: apiA,
    crypto: cryptoA,
    journal: new DurableJournal(new MemoryJournalStorage()),
    vault: vaultA,
    paths,
    autoMergeText: () => true,
    now: clock.now,
  });
  const engineB = new Reconciler({
    api: apiB,
    crypto: cryptoB,
    journal: new DurableJournal(new MemoryJournalStorage()),
    vault: vaultB,
    paths,
    autoMergeText: () => true,
    now: clock.now,
  });

  // Initial shared note
  vaultA.writeText("doc.md", "Header\n\nTop line\n\nMiddle\n\nBottom line\n");
  await engineA.sync();
  await engineB.sync();

  // Both devices go offline and edit DIFFERENT sections
  vaultA.writeText("doc.md", "Header\n\nTop line (PC)\n\nMiddle\n\nBottom line\n");
  vaultB.writeText("doc.md", "Header\n\nTop line\n\nMiddle\n\nBottom line (Phone)\n");

  await engineA.sync();
  await engineB.sync(); // Should auto-merge AND push merged version!
  await engineA.sync(); // PC pulls merged version!

  const expectedMerged = "Header\n\nTop line (PC)\n\nMiddle\n\nBottom line (Phone)\n";
  assert.equal(vaultB.readText("doc.md"), expectedMerged);
  assert.equal(vaultA.readText("doc.md"), expectedMerged);
  assert.deepEqual(await vaultB.list(), ["doc.md"]); // Zero conflict copies!

  // Now both edit the EXACT same line -> safe conflict copy MUST be created!
  vaultA.writeText("doc.md", "Header\n\nTop line (PC)\n\nMiddle PC\n\nBottom line (Phone)\n");
  vaultB.writeText("doc.md", "Header\n\nTop line (PC)\n\nMiddle Phone\n\nBottom line (Phone)\n");
  await engineA.sync();
  await engineB.sync();

  const filesAfterOverlap = await vaultB.list();
  assert.equal(filesAfterOverlap.length, 2);
  assert.ok(filesAfterOverlap.some((p) => p.includes("CloudSync conflict")));
});
