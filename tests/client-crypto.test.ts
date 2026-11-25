import assert from "node:assert/strict";
import { test } from "node:test";
import { IntegrityError, VaultCrypto, fromBase64url } from "../src/client/crypto.ts";
import { PortablePaths, conflictPath, foldPath } from "../src/client/paths.ts";
import type { VersionDescriptor } from "../src/protocol/v1.ts";
import { FakeClock, testId } from "./fixtures/protocol.ts";

const paths = new PortablePaths();
const clock = new FakeClock();
const vaultId = testId(101);
const key = new Uint8Array(32).fill(7);
const vector: VersionDescriptor = {
  fileId: testId(102), versionId: testId(103), operationId: testId(104),
  revision: 1, committedAtMs: clock.now(), issuedAtMs: clock.now(), namespaceRevision: 1,
  kind: "create", expectedFileRevision: null, expectedNamespaceRevision: 0,
  pathTag: "lVd15Kef_hHa3hyMKiUIZN5Pq8pZ7VaEcRZ6A_wyzaI",
  encryptedDescriptor: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8FLUTVxWOIdOT16FMde4UMOw2ZUxxaAOVjILplyttmICnCQTvBpf6RDjgyg6ZIIDFOLfviQ1qXOAFmoqZ9xzbX",
  blobs: [{ id: testId(105), ciphertextBytes: 20 }, { id: testId(106), ciphertextBytes: 20 }],
};
const chunks = new Map([
  [testId(105), fromBase64url("SLVPleZj5Z9T6s0-nruzeGXj_uw")],
  [testId(106), fromBase64url("dM4VxOisWdUPfBU9KNvUk_FB2p0")],
]);

test("Web Crypto opens the independently computed v1 descriptor and chunk vector", async () => {
  const encryption = await VaultCrypto.importKey(vaultId, key, paths);
  assert.equal(await encryption.pathTag("NoTeS/Cafe\u0301.md"), vector.pathTag);
  const version = await encryption.authenticate(vector);
  assert.equal(version.path, "notes/Café.md");
  assert.deepEqual(await version.download(async (id) => chunks.get(id)!), new Uint8Array([0, 1, 2, 3, 4, 5, 6, 7]));
  await assert.rejects(version.download(async (id) => chunks.get(id === testId(105) ? testId(106) : testId(105))!), IntegrityError);
  await assert.rejects(encryption.authenticate({ ...vector, expectedNamespaceRevision: 1 }), IntegrityError);
  await assert.rejects(encryption.authenticate({ ...vector, operationId: testId(110) }), IntegrityError);
  await assert.rejects(encryption.authenticate({ ...vector, blobs: vector.blobs.slice().reverse() }), IntegrityError);
  const foreign = await VaultCrypto.importKey(testId(998), key, paths);
  await assert.rejects(foreign.authenticate(vector), IntegrityError);
});

test("portable names reject reserved segments and allocate a valid conflict for a long Unicode basename", () => {
  for (const name of ["", "/abs.md", "C:/x.md", "x\\y.md", "../next.md", "x/..", "x/dot.", " space", "win/COM².txt", "NUL.md", "q//y", "bad\ud800"])
    assert.equal(paths.inspect(name).kind, "invalid", name);
  assert.equal(paths.inspect(".Obsidian/settings.json").kind, "excluded");
  assert.equal(paths.inspect(".trash/discarded.md").kind, "excluded");
  assert.equal(foldPath("Café.md"), foldPath("CAFE\u0301.MD"));
  assert.equal(foldPath("ẞ.md"), foldPath("ss.md"));
  const candidate = conflictPath(`${"é".repeat(125)}.md`, testId(700), 1);
  assert.equal(paths.inspect(candidate).kind, "included");
  assert.match(candidate, /\.md$/);
});

test("VaultCrypto compresses compressible Markdown with deflate-raw, skips incompressible binaries, and round-trips bit-for-bit", async () => {
  const encryption = await VaultCrypto.importKey(vaultId, key, paths);
  const bigMarkdown = new TextEncoder().encode("# Daily Note\n\n- Remember to optimize Cloudflare Free usage and keep notes clean.\n".repeat(400));
  const sealed = await encryption.seal({
    fileId: testId(201), versionId: testId(202), operationId: testId(203),
    issuedAtMs: clock.now(), kind: "create", expectedFileRevision: null, expectedNamespaceRevision: 0,
  }, "notes/big.md", bigMarkdown);

  const storedCiphertext = sealed.chunks.reduce((sum, c) => sum + c.bytes.byteLength, 0);
  assert.ok(storedCiphertext < bigMarkdown.byteLength * 0.15,
    `Expected >85% compression on repetitive Markdown, got ${storedCiphertext} vs ${bigMarkdown.byteLength}`);

  const descriptor: VersionDescriptor = {
    ...sealed.request,
    revision: 1,
    namespaceRevision: 1,
    committedAtMs: clock.now(),
  };
  const auth = await encryption.authenticate(descriptor);
  assert.equal(auth.path, "notes/big.md");
  assert.equal(auth.plaintextBytes, bigMarkdown.byteLength);
  const blobMap = new Map(sealed.chunks.map((c) => [c.id, c.bytes]));
  const restored = await auth.download(async (id) => blobMap.get(id)!);
  assert.deepEqual(restored, bigMarkdown);

  // Incompressible binary (.png with random bytes) stays uncompressed and round-trips cleanly.
  const randomPng = crypto.getRandomValues(new Uint8Array(2048));
  const sealedPng = await encryption.seal({
    fileId: testId(204), versionId: testId(205), operationId: testId(206),
    issuedAtMs: clock.now(), kind: "create", expectedFileRevision: null, expectedNamespaceRevision: 1,
  }, "images/photo.png", randomPng);
  assert.equal(sealedPng.chunks[0]!.bytes.byteLength, randomPng.byteLength + 16);
  const pngAuth = await encryption.authenticate({ ...sealedPng.request, revision: 2, namespaceRevision: 2, committedAtMs: clock.now() });
  const pngMap = new Map(sealedPng.chunks.map((c) => [c.id, c.bytes]));
  assert.deepEqual(await pngAuth.download(async (id) => pngMap.get(id)!), randomPng);
});
