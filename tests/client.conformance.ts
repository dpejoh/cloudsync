import assert from "node:assert/strict";
import { test } from "node:test";
import type { TestContext } from "node:test";
import { protocolDefaults } from "../src/protocol/v1.ts";
import type { OpenClients, TestDevice } from "./fixtures/client.ts";
import { fixtureFactory } from "./fixtures/load.ts";
import { FakeClock } from "./fixtures/protocol.ts";

const openClients = await fixtureFactory<OpenClients>("CLOUDSYNC_CLIENT_FIXTURE", "openClients", "tests/fixtures/reference-client.ts");

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const text = (value: string) => encoder.encode(value);

async function setup(t: TestContext, pageSize?: number) {
  const clock = new FakeClock();
  const vault = await openClients(pageSize === undefined ? { clock } : { clock, pageSize });
  t.after(() => vault.close());
  const left = await vault.addDevice();
  const right = await vault.addDevice();
  return { clock, vault, left, right };
}

async function establish(left: TestDevice, right: TestDevice, path = "notes/base.md") {
  await left.write(path, text("recorded base"));
  await left.sync();
  await right.sync();
  assert.equal(await read(right, path), "recorded base");
  return path;
}

async function read(device: TestDevice, path: string) {
  const file = (await device.files()).find((file) => file.path === path);
  return file === undefined ? undefined : decoder.decode(file.bytes);
}

async function localText(device: TestDevice) {
  return (await device.files()).map(({ path, bytes }) => ({ path, value: decoder.decode(bytes) })).sort((left, right) => left.path.localeCompare(right.path));
}

async function assertPreserved(device: TestDevice, ...values: string[]) {
  const saved = (await localText(device)).map(({ value }) => value);
  for (const value of values) assert.ok(saved.includes(value), `${JSON.stringify(value)} was lost`);
}

const syncThroughFailure = async (device: TestDevice) => {
  await device.sync().catch(() => {});
};

test("edit/edit preserves both versions and retry cannot multiply conflict copies", async (t) => {
  const { left, right } = await setup(t);
  const path = await establish(left, right);
  await left.write(path, text("remote edit"));
  await right.write(path, text("local edit"));
  await left.sync();
  await right.sync();
  await assertPreserved(right, "local edit", "remote edit");
  assert.ok((await right.issues()).some(({ kind, paths }) => kind === "conflict" && paths.includes(path)));
  const resolved = await localText(right);
  await right.restart();
  await right.sync();
  assert.deepEqual(await localText(right), resolved);
});

test("remote delete and local edit, and remote edit and local delete, preserve edited bytes", async (t) => {
  const { left, right } = await setup(t);
  const first = await establish(left, right, "deletion.md");
  await right.write(first, text("unsynced edit"));
  await left.remove(first);
  await left.sync();
  await right.sync();
  await assertPreserved(right, "unsynced edit");

  const second = await establish(left, right, "edit.md");
  await left.write(second, text("server edit"));
  await right.remove(second);
  await left.sync();
  await right.sync();
  await assertPreserved(right, "server edit");
});

test("observed rename preserves identity and concurrent edit stays recoverable", async (t) => {
  const { left, right, vault } = await setup(t);
  const path = await establish(left, right);
  const first = (await vault.history()).find((entry) => entry.path === path);
  assert.ok(first);
  await left.rename(path, "notes/moved.md");
  await right.write(path, text("edit during rename"));
  await left.sync();
  await right.sync();
  const renamed = (await vault.history()).find(({ kind, path }) => kind === "rename" && path === "notes/moved.md");
  assert.ok(renamed);
  assert.equal(renamed.fileId, first.fileId);
  await assertPreserved(right, "edit during rename");
});

test("restore after an intervening edit retains the edited head and the selected version", async (t) => {
  const { left, right, vault } = await setup(t);
  const path = await establish(left, right, "restore.md");
  const initialRevision = await vault.remoteRevision();
  await left.write(path, text("second version"));
  await left.sync();
  await right.sync();
  await right.write(path, text("edit during restore"));
  await left.restore(path, initialRevision);
  await left.sync();
  await right.sync();
  await assertPreserved(right, "recorded base", "edit during restore");
  assert.ok((await vault.history()).some(({ kind, path: candidate }) => kind === "restore" && candidate === path));
});

test("conflict allocation rechecks an occupied destination and preserves the unrelated bytes", async (t) => {
  const { left, right } = await setup(t);
  const path = await establish(left, right);
  await right.write(path, text("important local bytes"));
  let occupiedPath: string | undefined;
  right.beforeConflictWrite(async (candidate) => {
    occupiedPath = candidate;
    await right.write(candidate, text("owner's reserved bytes"), { emitEvent: false });
  });
  await left.write(path, text("important remote bytes"));
  await left.sync();
  await right.sync();
  await assertPreserved(right, "important remote bytes", "important local bytes");
  assert.ok(occupiedPath);
  assert.equal(await read(right, occupiedPath), "owner's reserved bytes");
  const resolved = await localText(right);
  await right.restart();
  await right.sync();
  assert.deepEqual(await localText(right), resolved);
});

test("same mtime changes are recognized and an incomplete or silent observation never deletes", async (t) => {
  const { left, right, vault } = await setup(t);
  const path = "mtime.md";
  await left.write(path, text("first"), { mtime: 100 });
  await left.sync();
  await right.sync();
  await left.write(path, text("other"), { mtime: 100, emitEvent: false });
  await left.restart();
  await left.sync();
  await right.sync();
  assert.equal(await read(right, path), "other");
  const revision = await vault.remoteRevision();
  left.omitFromNextListing([path]);
  await left.sync();
  assert.equal(await vault.remoteRevision(), revision);
  await left.remove(path, { emitEvent: false });
  await left.restart();
  await left.sync();
  assert.equal(await vault.remoteRevision(), revision);
  await right.sync();
  assert.equal(await read(right, path), "other");
});

test("application handles a last-moment edit with no event and a host without safe replacement", async (t) => {
  const { left, right } = await setup(t);
  const path = await establish(left, right);
  right.beforeReplacement(() => right.write(path, text("last-moment unsignaled edit"), { emitEvent: false }));
  await left.write(path, text("first incoming change"));
  await left.sync();
  await right.sync();
  await assertPreserved(right, "last-moment unsignaled edit", "first incoming change");

  const second = await establish(left, right, "unsafe-replacement.md");
  right.setSafeReplacement(false);
  await left.write(second, text("second incoming change"));
  await left.sync();
  await right.sync();
  assert.equal(await read(right, second), "recorded base");
  await assertPreserved(right, "second incoming change");
  assert.ok((await right.issues()).some(({ kind, paths }) => kind === "conflict" && paths.includes(second)));
});

for (const point of ["after_staging", "during_replacement", "before_checkpoint"] as const) {
  test(`interrupted application at ${point} leaves a journal and never advances an unresolved checkpoint`, async (t) => {
    const { left, right, vault } = await setup(t, 1);
    const path = await establish(left, right);
    const checkpoint = await right.checkpoint();
    assert.ok(checkpoint);
    await left.write(path, text("recoverable new bytes"));
    await left.sync();
    right.interruptNextApply(point);
    await syncThroughFailure(right);
    assert.deepEqual(await right.checkpoint(), checkpoint);
    assert.ok(await right.pendingLocalApply());
    await right.restart();
    await right.sync();
    assert.equal(await read(right, path), "recoverable new bytes");
    assert.equal((await right.checkpoint())?.revision, await vault.remoteRevision());
    assert.equal(await right.pendingLocalApply(), false);
  });
}

test("case-only rename keeps identity and normalization collisions remain local and visible", async (t) => {
  const { left, right, vault } = await setup(t);
  const path = await establish(left, right, "Notes.md");
  const firstId = (await vault.history()).find(({ path: candidate }) => path === candidate)?.fileId;
  assert.ok(firstId);
  await left.rename(path, "notes.md");
  await left.sync();
  await right.sync();
  assert.equal(await read(right, "notes.md"), "recorded base");
  assert.equal(await read(right, path), undefined);
  assert.equal((await vault.history()).find(({ kind }) => kind === "rename")?.fileId, firstId);

  const pairs = [["Café.md", "Cafe\u0301.md"], ["Guide.md", "guide.md"], ["a", "a/b.md"]] as const;
  const revision = await vault.remoteRevision();
  for (const [first, second] of pairs) {
    await left.write(first, text(first));
    await left.write(second, text(second));
  }
  await left.sync();
  assert.equal(await vault.remoteRevision(), revision);
  for (const [first, second] of pairs) {
    assert.equal(await read(left, first), first);
    assert.equal(await read(left, second), second);
    assert.ok((await left.issues()).some(({ kind, paths }) => kind === "collision" && paths.includes(first) && paths.includes(second)));
  }
});

test("the 32 MiB binary boundary and empty files round-trip and unsupported files stay local", async (t) => {
  const { left, right } = await setup(t);
  const binary = new Uint8Array(protocolDefaults.maxPlaintextFileBytes);
  for (let index = 0; index < binary.length; index++) binary[index] = (index ^ (index >>> 8)) & 255;
  await left.write("attachments/max.bin", binary);
  await left.write("empty.md", new Uint8Array());
  await left.write("attachments/oversize.bin", new Uint8Array(protocolDefaults.maxPlaintextFileBytes + 1));
  await left.write(".obsidian/settings.json", text("local configuration"));
  await left.write(".trash/private.md", text("local trash"));
  await left.sync();
  await right.sync();
  const received = new Map((await right.files()).map(({ path, bytes }) => [path, bytes]));
  assert.deepEqual(received.get("attachments/max.bin"), binary);
  assert.equal(received.get("empty.md")?.length, 0);
  assert.equal(received.has("attachments/oversize.bin"), false);
  assert.equal(received.has(".obsidian/settings.json"), false);
  assert.equal(received.has(".trash/private.md"), false);
  assert.ok((await left.files()).some(({ path, bytes }) => path === "attachments/oversize.bin" && bytes.length === binary.length + 1));
  assert.ok((await left.issues()).some(({ kind, paths }) => kind === "unsupported" && paths.includes("attachments/oversize.bin")));
});

test("snapshot replacement does not acknowledge partial work and resumes with later changes", async (t) => {
  const { clock, left, right, vault } = await setup(t, 1);
  const old = await establish(left, right);
  const checkpoint = await right.checkpoint();
  assert.ok(checkpoint);
  await left.write("one.md", text("one before snapshot"));
  await left.sync();
  await left.write("two.md", text("two before snapshot"));
  await left.sync();
  clock.advance(protocolDefaults.feedRetentionMs + 1);
  right.interruptNextApply("before_checkpoint");
  await syncThroughFailure(right);
  assert.deepEqual(await right.checkpoint(), checkpoint);
  await left.write("two.md", text("two after snapshot"));
  await left.sync();
  await right.restart();
  await right.sync();
  assert.equal(await read(right, old), "recorded base");
  assert.equal(await read(right, "one.md"), "one before snapshot");
  assert.equal(await read(right, "two.md"), "two after snapshot");
  assert.equal((await right.checkpoint())?.revision, await vault.remoteRevision());
});

test("a paused multi-entry change page resumes from only its durably applied prefix", async (t) => {
  const { left, right, vault } = await setup(t, 10);
  const base = await establish(left, right);
  const checkpoint = await right.checkpoint();
  assert.ok(checkpoint);
  await left.write(base, text("first entry"));
  await left.sync();
  await left.write("second.md", text("second entry"));
  await left.sync();
  right.interruptNextApply("after_staging", 2);
  await syncThroughFailure(right);
  assert.equal(await read(right, base), "first entry");
  assert.equal(await read(right, "second.md"), undefined);
  const paused = await right.checkpoint();
  assert.ok(paused && [checkpoint.revision, checkpoint.revision + 1].includes(paused.revision));
  await right.restart();
  await right.sync();
  assert.equal(await read(right, "second.md"), "second entry");
  assert.equal((await right.checkpoint())?.revision, await vault.remoteRevision());
});

for (const tamper of ["corrupt_chunk", "swap_chunks", "alter_path_tag", "forge_tombstone", "malformed_change_page", "unavailable_changes"] as const) {
  test(`incoming ${tamper} leaves usable bytes and the prior checkpoint`, async (t) => {
    const { left, right } = await setup(t);
    const path = await establish(left, right);
    const checkpoint = await right.checkpoint();
    assert.ok(checkpoint);
    if (tamper === "forge_tombstone") {
      await left.remove(path);
    } else if (tamper === "swap_chunks") {
      const large = new Uint8Array(protocolDefaults.maxCiphertextChunkBytes + 32);
      let x = 0x12345678;
      for (let i = 0; i < large.length; i++) {
        x ^= x << 13;
        x ^= x >>> 17;
        x ^= x << 5;
        large[i] = x & 0xff;
      }
      await left.write(path, large);
    } else {
      await left.write(path, text("authenticated incoming change"));
    }
    await left.sync();
    right.tamperNextIncoming(tamper);
    await syncThroughFailure(right);
    assert.equal(await read(right, path), "recorded base");
    assert.deepEqual(await right.checkpoint(), checkpoint);
    assert.ok((await right.issues()).some(({ kind }) => kind === "integrity" || kind === "unavailable"));
  });
}

test("a same-generation rollback is rejected and confirmed generation recovery preserves newer edits", async (t) => {
  const { left, right, vault } = await setup(t);
  const path = await establish(left, right);
  const backup = await vault.backup();
  await left.write(path, text("post-backup version"));
  await left.sync();
  await right.sync();
  const checkpoint = await right.checkpoint();
  assert.ok(checkpoint);
  await right.write(path, text("post-backup unsynced edit"));
  await vault.restoreBackup(backup, "same");
  await syncThroughFailure(right);
  assert.deepEqual(await right.checkpoint(), checkpoint);
  assert.equal(await read(right, path), "post-backup unsynced edit");
  assert.ok((await right.issues()).some(({ kind }) => kind === "rollback"));

  await vault.restoreBackup(backup, "new");
  await syncThroughFailure(right);
  assert.deepEqual(await right.checkpoint(), checkpoint);
  assert.ok((await right.issues()).some(({ kind }) => kind === "recovery"));
  await right.confirmRecovery();
  await right.sync();
  await assertPreserved(right, "post-backup unsynced edit");
  assert.notEqual((await right.checkpoint())?.generation, checkpoint.generation);
});

test("an observed rename chain retains identity and a deleted head can be restored from history", async (t) => {
  const { left, right, vault } = await setup(t);
  const original = await establish(left, right);
  const created = (await vault.history())[0];
  assert.ok(created);
  await left.rename(original, "between.md");
  await left.rename("between.md", "final.md");
  await left.sync();
  await right.sync();
  assert.equal(await read(right, original), undefined);
  assert.equal(await read(right, "final.md"), "recorded base");
  assert.equal((await vault.history()).find(({ kind }) => kind === "rename")?.fileId, created.fileId);
  await left.remove("final.md");
  await left.sync();
  await right.sync();
  assert.equal(await read(right, "final.md"), undefined);
  await left.restore("final.md", created.revision);
  await left.sync();
  await right.sync();
  assert.equal(await read(right, "final.md"), "recorded base");
  assert.equal((await vault.history()).find(({ kind }) => kind === "restore")?.fileId, created.fileId);
});

test("a host that cannot safely apply a tombstone keeps the local file without resurrecting it", async (t) => {
  const { left, right, vault } = await setup(t);
  const path = await establish(left, right);
  right.setSafeReplacement(false);
  await left.remove(path);
  await left.sync();
  const revision = await vault.remoteRevision();
  await right.sync();
  await right.restart();
  await right.sync();
  assert.equal(await read(right, path), "recorded base");
  assert.ok((await right.issues()).some(({ kind, paths }) => kind === "conflict" && paths.includes(path)));
  assert.equal(await vault.remoteRevision(), revision);
});

test("a failed snapshot page is retryable and a retained tombstone authenticates an expired-feed deletion", async (t) => {
  const { clock, left, right, vault } = await setup(t, 10);
  const path = await establish(left, right);
  const checkpoint = await right.checkpoint();
  await left.remove(path);
  await left.write("after.md", text("new snapshot head"));
  await left.sync();
  clock.advance(protocolDefaults.feedRetentionMs + 1);
  right.tamperNextIncoming("corrupt_snapshot_descriptor");
  await syncThroughFailure(right);
  assert.deepEqual(await right.checkpoint(), checkpoint);
  assert.equal(await read(right, path), "recorded base");
  assert.equal(await read(right, "after.md"), undefined);
  await right.restart();
  await right.sync();
  assert.equal(await read(right, path), undefined);
  assert.equal(await read(right, "after.md"), "new snapshot head");
  assert.equal((await right.checkpoint())?.revision, await vault.remoteRevision());
});

test("a lost outbound commit response replays stored ciphertext and preserves a later local edit", async (t) => {
  const { left, right, vault } = await setup(t);
  const path = "outbound.md";
  await left.write(path, text("first bytes"));
  left.tamperNextIncoming("lose_commit_response");
  await syncThroughFailure(left);
  assert.equal(await vault.remoteRevision(), 1);
  await left.write(path, text("edit after response loss"));
  await left.restart();
  await left.sync();
  await right.sync();
  assert.equal(await read(right, path), "edit after response loss");
  const versions = await vault.history();
  assert.deepEqual(versions.map(({ kind }) => kind), ["create", "update"]);
  assert.equal(versions[0]?.fileId, versions[1]?.fileId);
});
