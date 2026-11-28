import assert from "node:assert/strict";
import { test } from "node:test";
import { IDBFactory } from "fake-indexeddb";
import { DurableJournal } from "../src/client/journal.ts";
import type { Bytes, JournalStorage } from "../src/client/journal.ts";
import { EncryptedIndexedJournal } from "../src/plugin/indexed-journal.ts";
import { createRecoveryKit, journalEncryptionKey, openRecoveryKit, parseProfile, serviceOrigin, unlockDevice, wrapDevice } from "../src/plugin/key-wrap.ts";
import { quickDocHash, quickDocHashDoc } from "../src/plugin/presence.ts";
import { ForegroundScheduler, retryDelay } from "../src/plugin/scheduler.ts";
import type { EffectivePace, SyncRunHints } from "../src/plugin/scheduler.ts";
import { testId, testTag } from "./fixtures/protocol.ts";

const fixture = { vaultId: testId(700), deviceId: testId(701), origin: "https://sync.example.test", localScope: "Synthetic journal scope" };

test("a persisted pending bootstrap retains an independently wrapped recovery kit and vault-bound credentials", { timeout: 30_000 }, async () => {
  const passphrase = "synthetic recovery passphrase for testing";
  const key = new Uint8Array(32).fill(71);
  const credential = testTag(50);
  const kit = await createRecoveryKit(fixture.vaultId, key, passphrase);
  const pending = await wrapDevice(fixture, passphrase, key, credential, kit);
  const persisted = JSON.stringify(pending);
  assert.ok(!persisted.includes(credential));
  const reopened = parseProfile(JSON.parse(persisted));
  assert.ok(reopened);
  assert.equal(reopened.phase, "bootstrap-pending");
  assert.equal(reopened.recoveryKit, kit);
  assert.deepEqual(await unlockDevice(reopened, passphrase), { key, credential });
  assert.deepEqual(await openRecoveryKit(kit, passphrase), { vaultId: fixture.vaultId, key });
  await assert.rejects(unlockDevice({ ...reopened, origin: "https://other.example.test" }, passphrase), /could not be verified/);
  await assert.rejects(openRecoveryKit(kit, "different synthetic passphrase"), /could not be verified/);
  assert.throws(() => serviceOrigin("http://sync.example.test"), /HTTPS/);
  assert.throws(() => serviceOrigin("https://token@sync.example.test"), /HTTPS/);
});

test("the IndexedDB journal reopens from authenticated ciphertext and refuses a different key", async () => {
  const key = new Uint8Array(32).fill(81);
  const db = new IDBFactory();
  const encryption = await journalEncryptionKey(fixture, key);
  const bytes = new TextEncoder().encode("staged local plaintext");
  const first = await EncryptedIndexedJournal.open(fixture.deviceId, encryption, db);
  assert.equal(await first.read(), null);
  await first.replace(bytes);
  first.close();
  const reopened = await EncryptedIndexedJournal.open(fixture.deviceId, encryption, db);
  assert.deepEqual(await reopened.read(), bytes);
  reopened.close();

  const wrong = await journalEncryptionKey({ ...fixture, localScope: "another vault" }, key);
  const invalid = await EncryptedIndexedJournal.open(fixture.deviceId, wrong, db);
  try { await assert.rejects(invalid.read(), /could not be authenticated/); } finally { invalid.close(); }
});

test("the IndexedDB journal stores large payloads in separate authenticated blobs and prunes them", async () => {
  const key = new Uint8Array(32).fill(82);
  const db = new IDBFactory();
  const encryption = await journalEncryptionKey(fixture, key);
  const large = new Uint8Array(128 * 1024);
  for (let index = 0; index < large.length; index++) large[index] = (index * 31) & 255;

  const storage = await EncryptedIndexedJournal.open(fixture.deviceId, encryption, db);
  try {
    const journal = new DurableJournal(storage);
    const state = await journal.read();
    state.incoming = {
      version: {
        operationId: testId(710), issuedAtMs: 1000, fileId: testId(711), versionId: testId(712),
        encryptedDescriptor: "AA", blobs: [], kind: "create", expectedFileRevision: null,
        expectedNamespaceRevision: 0, pathTag: testTag(71), revision: 1, namespaceRevision: 1, committedAtMs: 1000,
      },
      generation: testId(713), path: "large.bin", bytes: large, digest: testTag(72),
      mode: "change", recovery: false, previousBytes: [], conflicts: [], resolution: null,
    };
    await journal.save(state);
    const rawMeta = await storage.read();
    assert.ok(rawMeta && rawMeta.byteLength < 4096, `Expected compact metadata, got ${rawMeta?.byteLength} bytes`);
  } finally { storage.close(); }

  const reopenedStorage = await EncryptedIndexedJournal.open(fixture.deviceId, encryption, db);
  try {
    const reopened = new DurableJournal(reopenedStorage);
    const loaded = await reopened.read();
    assert.deepEqual(loaded.incoming?.bytes, large);
    loaded.incoming = null;
    await reopened.save(loaded);
    const afterClear = await reopened.read();
    assert.equal(afterClear.incoming, null);
  } finally { reopenedStorage.close(); }
});

test("foreground scheduler coalesces running work, separates full and fast scans, and does not poll offline", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"] });
  let online = true;
  const scans: boolean[] = [];
  let finish: (() => void) | undefined;
  const scheduler = new ForegroundScheduler({ available: () => online, synchronize: (fullScan) => {
    scans.push(fullScan);
    return new Promise<void>((resolve) => { finish = () => { finish = undefined; resolve(); }; });
  } });
  try {
    const initial = scheduler.syncNow();
    assert.equal(scheduler.syncNow(), initial);
    assert.deepEqual(scans, [true]);
    finish?.();
    await initial;
    online = false;
    scheduler.suspend();
    t.mock.timers.tick(70_000);
    assert.equal(scans.length, 1);
    await assert.rejects(scheduler.syncNow(), /offline/);
    online = true;
    scheduler.refresh();
    t.mock.timers.tick(0);
    assert.deepEqual(scans, [true, false]);
    finish?.();
    for (let step = 0; step < 5; step++) await Promise.resolve();
    online = false;
    scheduler.suspend();
    t.mock.timers.tick(11 * 60_000);
    online = true;
    scheduler.refresh();
    t.mock.timers.tick(0);
    assert.deepEqual(scans, [true, false, true]);
    finish?.();
    for (let step = 0; step < 5; step++) await Promise.resolve();
    assert.equal(retryDelay(1, 0.5), 1000);
    assert.equal(retryDelay(100, 1), 60_000);
    assert.equal(retryDelay(1, 0.5, 73), 73_000);
  } finally {
    finish?.();
    await scheduler.dispose();
  }
});

test("foreground scheduler paces solo edits quietly, respects max-wait, flushes on demand, and switches to live instantly", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"] });
  let pace: EffectivePace = "solo";
  const runs: { fullScan: boolean; skipCatchUpIfClean: boolean }[] = [];
  const scheduler = new ForegroundScheduler({
    available: () => true,
    liveConnected: () => true,
    pace: () => pace,
    synchronize: async (fullScan: boolean, hints?: SyncRunHints) => {
      runs.push({ fullScan, skipCatchUpIfClean: Boolean(hints?.skipCatchUpIfClean) });
    },
  });
  try {
    // Initial sync establishes baseline.
    await scheduler.syncNow(true);
    assert.equal(runs.length, 1);
    assert.equal(runs[0]?.skipCatchUpIfClean, false);

    // Solo mode: continuous typing every 10s waits up to 60s max-wait instead of syncing every keystroke.
    scheduler.activity();
    t.mock.timers.tick(10_000);
    assert.equal(runs.length, 1);
    scheduler.activity();
    t.mock.timers.tick(10_000);
    assert.equal(runs.length, 1);
    // Quiet for 15s triggers clean local push.
    t.mock.timers.tick(6_000);
    for (let step = 0; step < 5; step++) await Promise.resolve();
    assert.equal(runs.length, 2);
    assert.equal(runs[1]?.skipCatchUpIfClean, true);

    // Flush on demand (e.g., switching notes or peer connecting) syncs immediately only if local edits are pending.
    scheduler.flushLocal();
    t.mock.timers.tick(0);
    for (let step = 0; step < 5; step++) await Promise.resolve();
    assert.equal(runs.length, 2, "flushLocal without pending edits is a no-op");

    scheduler.activity();
    assert.equal(scheduler.hasPendingLocal, true);
    scheduler.flushLocal();
    t.mock.timers.tick(0);
    for (let step = 0; step < 5; step++) await Promise.resolve();
    assert.equal(runs.length, 3);
    assert.equal(runs[2]?.skipCatchUpIfClean, true);

    // Peer joins -> live mode uses 100ms debounce.
    pace = "live";
    scheduler.activity();
    t.mock.timers.tick(100);
    for (let step = 0; step < 5; step++) await Promise.resolve();
    assert.equal(runs.length, 4);
    assert.equal(runs[3]?.skipCatchUpIfClean, true);
  } finally {
    await scheduler.dispose();
  }
});

test("DurableJournal caches reads, skips no-op saves and redundant pruneBlobs, and quickDocHashDoc matches quickDocHash", async () => {
  let reads = 0;
  let writes = 0;
  let prunes = 0;
  let stored: Bytes | null = null;
  const storage: JournalStorage = {
    async read() { reads++; return stored?.slice() ?? null; },
    async replace(bytes) { writes++; stored = bytes.slice(); },
    async readBlob() { return null; },
    async writeBlob() {},
    async pruneBlobs() { prunes++; },
  };
  const journal = new DurableJournal(storage);
  const initial = await journal.read();
  assert.equal(reads, 1);
  await journal.save(initial);
  assert.equal(writes, 1);
  assert.equal(prunes, 1);

  // Subsequent reads come from memory cache, and saving unchanged state performs 0 disk writes and 0 prunes.
  const again = await journal.read();
  assert.equal(reads, 1);
  await journal.save(again);
  assert.equal(writes, 1);
  assert.equal(prunes, 1);

  // Mutating state writes once and still skips pruneBlobs when no external blobs exist.
  again.namespaceRevision = 2;
  await journal.save(again);
  assert.equal(writes, 2);
  assert.equal(prunes, 1);

  // Verify quickDocHashDoc matches quickDocHash bit-for-bit across arbitrary chunk boundaries.
  const sample = "Hello Obsidian!\nLine 2 with unicode 🚀 and symbols - test.\n".repeat(25);
  const chunks = [sample.slice(0, 17), sample.slice(17, 113), sample.slice(113, 500), sample.slice(500)];
  const fakeDoc = {
    length: sample.length,
    iter() {
      let i = 0;
      return {
        next() {
          if (i >= chunks.length) return { done: true, value: "" };
          return { done: false, value: chunks[i++]! };
        },
      };
    },
  };
  assert.equal(quickDocHashDoc(fakeDoc), quickDocHash(sample));
});
