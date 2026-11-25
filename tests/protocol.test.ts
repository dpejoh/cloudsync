import assert from "node:assert/strict";
import { test } from "node:test";
import { protocolDefaults } from "../src/protocol/v1.ts";
import type { CommitRequest, VersionDescriptor } from "../src/protocol/v1.ts";
import {
  ProtocolError, canonicalCommit, isId, isSecret, parseChangePage, parseCommitRequest, parseErrorResponse,
  parsePageQuery, parseSnapshotPage, parseVersionDescriptor,
} from "../src/protocol/validation.ts";
import { ControlledTransport, FakeClock, createRequest, request, testId, testTag, updateRequest } from "./fixtures/protocol.ts";

function version(request: CommitRequest, revision: number, namespaceRevision = 1): VersionDescriptor {
  return { ...request, revision, namespaceRevision, committedAtMs: request.issuedAtMs };
}

test("wire identifiers and secrets use unambiguous encodings", () => {
  assert.equal(isId(testId(20)), true);
  assert.equal(isId(`${testId(20)}\n`), false);
  assert.equal(isId(testId(42).toUpperCase()), false);
  assert.equal(isSecret(testTag(42)), true);
  assert.equal(isSecret(`${"A".repeat(42)}B`), false);
  assert.equal(isSecret(`${testTag(42)}=`), false);
});

test("the canonical commit representation includes all mutation fields and preserves blob order", () => {
  const original = { ...createRequest(), blobs: [{ id: testId(30_000), ciphertextBytes: 20 }, { id: testId(30_001), ciphertextBytes: 21 }] };
  const reversedKeys = parseCommitRequest(Object.fromEntries(Object.entries(original).reverse()));
  assert.deepEqual(reversedKeys, original);
  assert.equal(canonicalCommit(original), canonicalCommit(reversedKeys));
  assert.notEqual(canonicalCommit(original), canonicalCommit({ ...original, blobs: original.blobs.slice().reverse() }));
  assert.notEqual(canonicalCommit(original), canonicalCommit({ ...original, expectedNamespaceRevision: 1 }));
  assert.notEqual(canonicalCommit(original), canonicalCommit({ ...original, encryptedDescriptor: "AQ" }));
});

test("operation variants validate expected bases, the namespace and tombstone fields without stray plaintext", () => {
  const create = createRequest();
  const update = updateRequest(create, 1, 2);
  const rename = { ...update, kind: "rename", expectedNamespaceRevision: 1, pathTag: testTag(3) };
  const remove = { ...update, kind: "delete", expectedNamespaceRevision: 1, pathTag: null };
  const restore = { ...update, kind: "restore", restoredFromRevision: 1 };
  assert.deepEqual(parseCommitRequest(rename), rename);
  assert.deepEqual(parseCommitRequest(remove), remove);
  assert.deepEqual(parseCommitRequest(restore), restore);
  for (const invalid of [
    { ...create, expectedFileRevision: 0 }, { ...create, expectedNamespaceRevision: undefined },
    { ...create, path: "plain.md" }, { ...update, expectedNamespaceRevision: 1 },
    { ...update, expectedFileRevision: 0 }, { ...rename, expectedNamespaceRevision: -1 },
    { ...remove, pathTag: testTag(2) }, { ...remove, blobs: [{ id: testId(99), ciphertextBytes: 16 }] },
    { ...restore, restoredFromRevision: 0 }, { ...restore, restoredFromRevision: undefined },
    { ...create, encryptedDescriptor: "A=" }, { ...create, encryptedDescriptor: "AZ" },
    { ...create, blobs: [{ id: testId(99), ciphertextBytes: 16 }, { id: testId(99), ciphertextBytes: 16 }] },
  ]) {
    assert.throws(() => parseCommitRequest(invalid), { code: "invalid_input", status: 400 });
  }
});

test("the exact attachment ceiling fits across bounded ciphertext chunks", () => {
  const { maxPlaintextFileBytes, maxCiphertextChunkBytes, authenticationTagBytes } = protocolDefaults;
  const maxChunkPlaintext = maxCiphertextChunkBytes - authenticationTagBytes;
  const fullChunks = Math.floor(maxPlaintextFileBytes / maxChunkPlaintext);
  const chunks = Array.from({ length: fullChunks }, (_, index) => ({ id: testId(30_000 + index), ciphertextBytes: maxCiphertextChunkBytes }));
  const tail = { id: testId(40_000), ciphertextBytes: maxPlaintextFileBytes % maxChunkPlaintext + authenticationTagBytes };
  const initial = createRequest();
  assert.deepEqual(parseCommitRequest({ ...initial, blobs: [...chunks, tail] }).blobs, [...chunks, tail]);
  assert.throws(() => parseCommitRequest({ ...initial, blobs: [...chunks, { ...tail, ciphertextBytes: tail.ciphertextBytes + 1 }] }), { status: 413 });
  assert.throws(() => parseCommitRequest({ ...initial, blobs: [{ ...tail, ciphertextBytes: maxCiphertextChunkBytes + 1 }] }), { status: 413 });
  assert.throws(() => parseCommitRequest({ ...initial, encryptedDescriptor: "A".repeat(protocolDefaults.maxDescriptorCharacters + 1) }), { status: 413 });
});

test("page queries reject duplicate, unknown, ambiguous, noncanonical and oversized inputs", () => {
  assert.deepEqual(parsePageQuery(new URLSearchParams("afterRevision=0&limit=14"), "changes"), { limit: 14, afterRevision: 0 });
  assert.deepEqual(parsePageQuery(new URLSearchParams("cursor=x_Y-z"), "snapshot"), { cursor: "x_Y-z" });
  for (const query of ["limit=1&limit=2", "offset=2", "limit=01", "limit=1%0A", "afterRevision=1e3", "afterRevision=+1", "cursor=", "cursor=abc%0A", "cursor=abc&afterRevision=1"]) {
    assert.throws(() => parsePageQuery(new URLSearchParams(query), "changes"), ProtocolError);
  }
  assert.throws(() => parsePageQuery(new URLSearchParams("afterRevision=1"), "snapshot"), ProtocolError);
  assert.throws(() => parsePageQuery(new URLSearchParams(`limit=${protocolDefaults.maxPageSize + 1}`), "versions"), { code: "limit_exceeded" });
});

test("a malformed or noncontiguous feed never parses as an empty vault", () => {
  const creation = createRequest();
  const one = version(creation, 1);
  const two = version(updateRequest(creation, 1, 2), 2);
  const page = { generation: testId(700), changes: [one, two], upperRevision: 2, nextCursor: null };
  assert.deepEqual(parseChangePage(page), page);
  for (const invalid of [
    {}, { ...page, changes: undefined }, { ...page, changes: {} }, { ...page, changes: [two, one] },
    { ...page, changes: [one, { ...two, revision: 3 }], upperRevision: 3 },
    { ...page, upperRevision: 1 }, { ...page, upperRevision: 3 },
    { ...page, nextCursor: "extra" }, { ...page, changes: [], nextCursor: "unexpected" },
  ]) {
    assert.throws(() => parseChangePage(invalid), ProtocolError);
  }
});

test("a pinned snapshot page validates its identity and tombstones and rejects duplicates and future versions", () => {
  const creation = createRequest();
  const one = version(creation, 1);
  const page = { generation: testId(700), snapshotId: testId(701), files: [one], revision: 1, namespaceRevision: 1, nextCursor: null };
  assert.deepEqual(parseSnapshotPage(page), page);
  assert.throws(() => parseSnapshotPage({ ...page, snapshotId: "" }), ProtocolError);
  assert.throws(() => parseSnapshotPage({ ...page, files: [one, one] }), ProtocolError);
  const remove = version({ ...updateRequest(creation, 1, 2), kind: "delete", expectedNamespaceRevision: 1, pathTag: null }, 2);
  const deleted = { ...page, files: [remove], revision: 2 };
  assert.deepEqual(parseSnapshotPage(deleted), deleted);
  assert.throws(() => parseSnapshotPage({ ...deleted, files: [{ ...remove, pathTag: testTag(2) }] }), ProtocolError);
  assert.throws(() => parseSnapshotPage({ ...page, files: [version(creation, 2)] }), ProtocolError);
  assert.throws(() => parseVersionDescriptor({ ...remove, expectedFileRevision: 2 }), ProtocolError);
});

test("error envelopes agree with the HTTP status and carry applicable recovery hints", () => {
  assert.deepEqual(parseErrorResponse({ error: "throttled", retryAfterSeconds: 12 }, 429), { error: "throttled", retryAfterSeconds: 12 });
  assert.deepEqual(parseErrorResponse({ error: "cursor_expired", snapshotCursor: "snapshot_2" }, 410), { error: "cursor_expired", snapshotCursor: "snapshot_2" });
  assert.throws(() => parseErrorResponse({ error: "not_found" }, 503), ProtocolError);
  assert.throws(() => parseErrorResponse({ error: "throttled" }, 429), ProtocolError);
  assert.throws(() => parseErrorResponse({ error: "unavailable", snapshotCursor: "cursor" }, 503), ProtocolError);
});

test("the fake clock and controlled transport can delay, drop and replay responses", async () => {
  const clock = new FakeClock();
  const first = clock.now();
  clock.advance(1234);
  assert.equal(clock.now(), first + 1234);
  let requests = 0;
  const transport = new ControlledTransport(async () => new Response(String(++requests)));
  const delayed = transport.delayNextResponse();
  let delivered = false;
  const delivery = transport.fetch(request("/first")).then((response) => {
    delivered = true;
    return response.text();
  });
  await delayed.arrived;
  assert.equal(delivered, false);
  delayed.release();
  assert.equal(await delivery, "1");
  transport.dropNextResponse();
  await assert.rejects(transport.fetch(request("/second")), /lost response/);
  transport.replayLastResponse();
  const replay = await transport.fetch(request("/third"));
  assert.equal(await replay.text(), "2");
  assert.equal(requests, 3);
});
