import assert from "node:assert/strict";
import test from "node:test";
import { VaultApi, redeemDevice } from "../src/client/api.ts";
import { sha256 } from "@noble/hashes/sha2.js";
import { base64url, VaultCrypto } from "../src/client/crypto.ts";
import { SyncFilter, classifySafeConfigPath } from "../src/client/filter.ts";
import { DurableJournal } from "../src/client/journal.ts";
import type { Bytes, JournalStorage } from "../src/client/journal.ts";
import { PortablePaths } from "../src/client/paths.ts";
import { Reconciler } from "../src/client/reconcile.ts";
import type { LocalResult, LocalVault } from "../src/client/vault.ts";
import { ActivityLog } from "../src/plugin/activity-log.ts";
import { diffText } from "../src/plugin/diff.ts";
import { createPairingBundle, createRecoveryKit } from "../src/plugin/key-wrap.ts";
import { encodeQr, qrToSvgMarkup } from "../src/plugin/qr.ts";
import { newSecret } from "../src/server/crypto.ts";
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
  writeBytes(path: string, bytes: Bytes): void { this.#files.set(path, bytes.slice()); }
  readText(path: string): string | null { const b = this.#files.get(path); return b ? new TextDecoder().decode(b) : null; }
  delete(path: string): void { this.#files.delete(path); }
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

test("classifySafeConfigPath allows only safe opt-in config files and always denies secrets/plugins/workspaces", () => {
  assert.equal(classifySafeConfigPath(".obsidian/appearance.json"), "appearance");
  assert.equal(classifySafeConfigPath(".obsidian/themes/Minimal/theme.css"), "appearance");
  assert.equal(classifySafeConfigPath(".obsidian/themes/Minimal/manifest.json"), "appearance");
  assert.equal(classifySafeConfigPath(".obsidian/snippets/custom.css"), "snippets");
  assert.equal(classifySafeConfigPath(".obsidian/hotkeys.json"), "hotkeys");
  assert.equal(classifySafeConfigPath(".obsidian/app.json"), "coreSettings");
  assert.equal(classifySafeConfigPath(".obsidian/core-plugins.json"), "coreSettings");

  assert.equal(classifySafeConfigPath(".obsidian/workspace.json"), null);
  assert.equal(classifySafeConfigPath(".obsidian/workspace-mobile.json"), null);
  assert.equal(classifySafeConfigPath(".obsidian/graph.json"), null);
  assert.equal(classifySafeConfigPath(".obsidian/plugins/cloudsync/data.json"), null);
  assert.equal(classifySafeConfigPath(".obsidian/plugins/dataview/data.json"), "pluginSettings");
  assert.equal(classifySafeConfigPath(".obsidian/plugins/other/main.js"), null);
  assert.equal(classifySafeConfigPath(".obsidian/cache/index.bin"), null);
  assert.equal(classifySafeConfigPath(".obsidian/community-plugins.json"), null);
});

test("SyncFilter enforces excluded folders, attachment types, max file size, and opt-in config sync", () => {
  const filter = new SyncFilter({
    excludedFolders: ["Archive", "Private/Drafts/"],
    filters: { images: false, pdfs: true, audio: false, video: false, maxFileSizeMb: 5 },
    configSync: { appearance: false, snippets: true, hotkeys: false, coreSettings: false },
  });

  assert.equal(filter.shouldSync("Notes/hello.md", 100).allowed, true);
  assert.equal(filter.shouldSync("Archive/old.md", 100).allowed, false);
  assert.equal(filter.shouldSync("private/drafts/secret.md", 100).allowed, false);
  assert.equal(filter.shouldSync("Media/photo.png", 100).allowed, false);
  assert.equal(filter.shouldSync("Docs/book.pdf", 100).allowed, true);
  assert.equal(filter.shouldSync("Docs/huge.pdf", 6 * 1024 * 1024).allowed, false);
  assert.equal(filter.shouldSync("Media/song.mp3", 100).allowed, false);
  assert.equal(filter.shouldSync("Media/clip.mp4", 100).allowed, false);
  assert.equal(filter.shouldSync(".obsidian/snippets/tweaks.css", 100).allowed, true);
  assert.equal(filter.shouldSync(".obsidian/hotkeys.json", 100).allowed, false);
  assert.equal(filter.shouldSync(".obsidian/plugins/cloudsync/data.json", 100).allowed, false);
});

test("Reconciler respects per-device filters, opt-in config sync, never emits deletes for excluded folders, and exposes deleted files + previews", async (t) => {
  const clock = new FakeClock();
  const fixture = await openService({ clock });
  t.after(() => fixture.close());

  const origin = "https://sync.filter.test";
  const owner = new VaultApi(origin, fixture.ownerCredential, fixture.fetch);
  const invA = await owner.issueInvitation();
  const invB = await owner.issueInvitation();
  const devA = await redeemDevice(origin, invA.invitation, fixture.fetch, "PC");
  const devB = await redeemDevice(origin, invB.invitation, fixture.fetch, "Phone");

  const key = VaultCrypto.generateKey();
  const paths = new PortablePaths([".obsidian"], { allowSafeConfigSync: true, configDir: ".obsidian" });
  const cryptoA = await VaultCrypto.importKey(devA.vaultId, key, paths);
  const cryptoB = await VaultCrypto.importKey(devB.vaultId, key, paths);
  const apiA = new VaultApi(origin, devA.deviceCredential, fixture.fetch);
  const apiB = new VaultApi(origin, devB.deviceCredential, fixture.fetch);
  await apiA.confirmKey(await cryptoA.bootstrapProof(), true);
  await apiB.confirmKey(await cryptoB.bootstrapProof(), false);

  const vaultA = new MemoryVault();
  const vaultB = new MemoryVault();
  const filterA = new SyncFilter({
    excludedFolders: ["LocalOnly"],
    filters: { images: true, pdfs: true, audio: true, video: true, maxFileSizeMb: 32 },
    configSync: { appearance: false, snippets: false, hotkeys: true, coreSettings: false },
  });
  const filterB = new SyncFilter({
    excludedFolders: [],
    filters: { images: false, pdfs: true, audio: true, video: true, maxFileSizeMb: 32 },
    configSync: { appearance: false, snippets: false, hotkeys: false, coreSettings: false },
  });

  const engineA = new Reconciler({
    api: apiA,
    crypto: cryptoA,
    journal: new DurableJournal(new MemoryJournalStorage()),
    vault: vaultA,
    paths,
    filter: filterA,
    now: clock.now,
  });
  const engineB = new Reconciler({
    api: apiB,
    crypto: cryptoB,
    journal: new DurableJournal(new MemoryJournalStorage()),
    vault: vaultB,
    paths,
    filter: filterB,
    now: clock.now,
  });

  // Device A has: normal note, excluded folder note, image attachment, and opt-in hotkeys.json
  vaultA.writeText("note.md", "v1 content");
  vaultA.writeText("LocalOnly/private.md", "stay local");
  vaultA.writeBytes("photo.png", new Uint8Array([137, 80, 78, 71, 1, 2, 3, 4]));
  vaultA.writeText(".obsidian/hotkeys.json", "{\"editor:toggle-bold\":[]}");

  await engineA.sync();
  await engineB.sync();

  // Device B received note.md, did NOT receive LocalOnly, skipped photo.png (images=false), skipped hotkeys.json (hotkeys=false)
  assert.equal(vaultB.readText("note.md"), "v1 content");
  assert.equal(vaultB.readText("LocalOnly/private.md"), null);
  assert.equal(await vaultB.read("photo.png"), null);
  assert.equal(vaultB.readText(".obsidian/hotkeys.json"), null);

  // Now Device B enables images=true and applies filter change -> photo.png downloads!
  filterB.update({ filters: { images: true, pdfs: true, audio: true, video: true, maxFileSizeMb: 32 } });
  await engineB.applyFilterChange();
  assert.deepEqual(await vaultB.read("photo.png"), new Uint8Array([137, 80, 78, 71, 1, 2, 3, 4]));

  // Device A edits and deletes note.md -> Device B sees it in deletedFiles() and can preview pre-delete content
  vaultA.writeText("note.md", "v2 content before delete");
  await engineA.sync();
  vaultA.delete("note.md");
  await engineA.observe({ kind: "delete", path: "note.md" });
  await engineA.sync();
  await engineB.sync();

  const deleted = await engineB.deletedFiles();
  assert.equal(deleted.length, 1);
  assert.equal(deleted[0]!.path, "note.md");
  const preview = await engineB.downloadVersionBytes(deleted[0]!.fileId, deleted[0]!.revision - 1);
  assert.ok(preview);
  assert.equal(new TextDecoder().decode(preview.bytes), "v2 content before delete");
});

test("diffText computes accurate line diffs and handles identical/modified content", () => {
  const same = diffText("a\nb\nc", "a\nb\nc");
  assert.equal(same.added, 0);
  assert.equal(same.removed, 0);
  assert.equal(same.lines.length, 3);

  const changed = diffText("line 1\nold line\nline 3", "line 1\nnew line\nextra\nline 3");
  assert.equal(changed.removed, 1);
  assert.equal(changed.added, 2);
  assert.deepEqual(changed.lines.map((l) => `${l.kind}:${l.text}`), [
    "same:line 1",
    "remove:old line",
    "add:new line",
    "add:extra",
    "same:line 3",
  ]);
});

test("encodeQr and qrToSvgMarkup encode both short strings and full pairing bundles cleanly", async () => {
  const shortQr = encodeQr("hello cloudsync");
  assert.equal(shortQr.version, 1);
  assert.equal(shortQr.size, 21);
  // Top-left finder corners and dark module invariant
  assert.equal(shortQr.modules[0], 1);
  assert.equal(shortQr.modules[6], 1);
  assert.equal(shortQr.modules[(shortQr.size - 8) * shortQr.size + 8], 1);

  const key = VaultCrypto.generateKey();
  const vaultId = crypto.randomUUID();
  const kit = await createRecoveryKit(vaultId, key, "strong test passphrase");
  const bundle = createPairingBundle({
    origin: "https://sync.example.com",
    invitation: newSecret(),
    recoveryKit: kit,
    vaultId,
  });
  const svg = qrToSvgMarkup(bundle);
  assert.ok(svg.startsWith("<svg "));
  assert.ok(svg.includes("</svg>"));
});

test("ActivityLog caps entries and redacts file paths while keeping extensions", async () => {
  const log = new ActivityLog(3);
  log.record({ kind: "upload", path: "Secrets/My Diary.md", bytes: 42 });
  log.record({ kind: "download", path: "Notes/Alpha.md", bytes: 100 });
  log.record({ kind: "conflict", path: "Notes/Beta.md", detail: "conflict" });
  log.record({ kind: "skip", path: "Media/Clip.mp4", detail: "filter:video" });

  assert.equal(log.entries().length, 3);
  const redacted = await log.formatRedacted();
  assert.ok(!redacted.includes("Alpha"));
  assert.ok(!redacted.includes("Beta"));
  assert.ok(!redacted.includes("Clip"));
  assert.ok(redacted.includes(".md"));
  assert.ok(redacted.includes(".mp4"));
});
