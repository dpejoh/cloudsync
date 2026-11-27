import assert from "node:assert/strict";
import { test } from "node:test";
import type { TestContext } from "node:test";
import { endpoints, errorStatus, protocolDefaults } from "../src/protocol/v1.ts";
import type { CommitRequest, ErrorCode, RedeemResponse } from "../src/protocol/v1.ts";
import {
  parseChangePage, parseCommitResponse, parseDevicesResponse, parseErrorResponse, parseInvitationResponse,
  parseLimits, parseRedeemResponse, parseSnapshotPage, parseVersionsPage,
} from "../src/protocol/validation.ts";
import { fixtureFactory } from "./fixtures/load.ts";
import { ControlledTransport, FakeClock, commitRequest, createRequest, request, testId, testTag, updateRequest } from "./fixtures/protocol.ts";
import type { OpenService, ServiceFixture, ServiceFixtureOptions } from "./fixtures/service.ts";

const openService = await fixtureFactory<OpenService>("CLOUDSYNC_SERVICE_FIXTURE", "openService", "tests/fixtures/node-service.ts");
const defaultProof = testTag(55);

async function setup(t: TestContext, options: Omit<ServiceFixtureOptions, "clock"> = {}) {
  const clock = new FakeClock();
  const service = await openService({ clock, ...options });
  t.after(() => service.close());
  const device = await enroll(service);
  return { clock, service, device, key: device.deviceCredential };
}

async function json<T>(response: Response, status: number, parse: (body: unknown) => T): Promise<T> {
  assert.equal(response.status, status);
  assert.match(response.headers.get("content-type") ?? "", /^application\/json(?:;|$)/i);
  return parse(await response.json());
}

async function expectError(response: Response, code: ErrorCode) {
  const failure = await json(response, errorStatus[code], (body) => parseErrorResponse(body, response.status));
  assert.equal(failure.error, code);
  return failure;
}

function invite(service: ServiceFixture, credential = service.ownerCredential) {
  return service.fetch(request(endpoints.invitations, { method: "POST", credential }));
}

function redeem(service: ServiceFixture, invitation: string) {
  return service.fetch(request(endpoints.redeem, { method: "POST", body: { invitation } }));
}

async function enroll(service: ServiceFixture): Promise<RedeemResponse> {
  const registration = await register(service);
  assert.equal((await confirmKey(service, registration.deviceCredential, defaultProof, true)).status, 204);
  return registration;
}

async function register(service: ServiceFixture): Promise<RedeemResponse> {
  const { invitation } = await json(await invite(service), 201, parseInvitationResponse);
  return json(await redeem(service, invitation), 200, parseRedeemResponse);
}

function confirmKey(service: ServiceFixture, credential: string, proof: string, initialize: boolean) {
  return service.fetch(request(endpoints.confirmKey, { method: "POST", credential, body: { proof, initialize } }));
}

async function commit(service: ServiceFixture, credential: string, mutation: CommitRequest) {
  return json(await service.fetch(commitRequest(mutation, credential)), 200, parseCommitResponse);
}

async function changes(service: ServiceFixture, credential: string, query = "") {
  return json(await service.fetch(request(endpoints.changes + query, { credential })), 200, parseChangePage);
}

async function stage(service: ServiceFixture, credential: string, blobId: string, body: Uint8Array<ArrayBuffer>) {
  return service.fetch(request(endpoints.blob(blobId), { method: "PUT", credential, body }));
}

test("invitations are owner-only, expire, redeem once and yield independently revocable credentials", async (t) => {
  const { clock, service, device, key } = await setup(t);
  await expectError(await invite(service, key), "forbidden");
  const expired = await json(await invite(service), 201, parseInvitationResponse);
  assert.equal(expired.expiresAtMs, clock.now() + protocolDefaults.invitationTtlMs);
  clock.advance(protocolDefaults.invitationTtlMs);
  await expectError(await redeem(service, expired.invitation), "invitation_invalid");

  const { invitation } = await json(await invite(service), 201, parseInvitationResponse);
  const attempts = await Promise.all([redeem(service, invitation), redeem(service, invitation)]);
  const winner = attempts.find((response) => response.status === 200);
  const rejected = attempts.find((response) => response.status === 409);
  assert.ok(winner && rejected);
  await expectError(rejected, "invitation_invalid");
  const other = await json(winner, 200, parseRedeemResponse);
  assert.equal(other.vaultId, device.vaultId);
  assert.notEqual(other.deviceId, device.deviceId);
  assert.notEqual(other.deviceCredential, key);

  await expectError(await service.fetch(request(endpoints.devices, { credential: key })), "forbidden");
  const list = await json(await service.fetch(request(endpoints.devices, { credential: service.ownerCredential })), 200, parseDevicesResponse);
  assert.equal(list.devices.filter((entry) => entry.revokedAtMs === null).length, 2);
  assert.equal((await service.fetch(request(endpoints.device(device.deviceId), { credential: service.ownerCredential, method: "DELETE" }))).status, 204);
  await service.restart();
  await expectError(await service.fetch(request(endpoints.changes, { credential: key })), "unauthenticated");
  assert.deepEqual((await changes(service, other.deviceCredential)).changes, []);
});

test("concurrent initialization accepts one proof and can recover a confirmed bootstrap after response loss", async (t) => {
  const service = await openService({ clock: new FakeClock() });
  t.after(() => service.close());
  const first = await register(service);
  const second = await register(service);
  const otherProof = testTag(56);
  await expectError(await service.fetch(commitRequest(createRequest(), first.deviceCredential)), "key_unconfirmed");
  await expectError(await confirmKey(service, second.deviceCredential, otherProof, false), "key_unconfirmed");
  const transport = new ControlledTransport((incoming) => service.fetch(incoming));
  const hold = transport.delayNextResponse();
  const tryFirst = transport.fetch(request(endpoints.confirmKey, { method: "POST", credential: first.deviceCredential,
    body: { proof: defaultProof, initialize: true } }));
  const trySecond = confirmKey(service, second.deviceCredential, otherProof, true);
  const competitor = await trySecond;
  await hold.arrived;
  hold.release();
  const initial = await tryFirst;
  assert.deepEqual([initial.status, competitor.status].sort(), [204, 409]);
  const winner = initial.status === 204 ? first : second;
  const loser = initial.status === 204 ? second : first;
  const proof = initial.status === 204 ? defaultProof : otherProof;
  const losingResponse = initial.status === 409 ? initial : competitor;
  await expectError(losingResponse, "key_conflict");
  await expectError(await service.fetch(commitRequest(createRequest(), loser.deviceCredential)), "key_unconfirmed");
  transport.dropNextResponse();
  await assert.rejects(transport.fetch(request(endpoints.confirmKey, { method: "POST", credential: winner.deviceCredential,
    body: { proof, initialize: true } })), /lost response/);
  await service.restart();
  assert.equal((await confirmKey(service, winner.deviceCredential, proof, true)).status, 204);
  const recovered = await register(service);
  assert.equal((await confirmKey(service, recovered.deviceCredential, proof, false)).status, 204);
  assert.equal((await commit(service, recovered.deviceCredential, createRequest())).version.revision, 1);
});

test("concurrent writers share one atomic base, with idempotent restart and lost-response recovery", async (t) => {
  const { clock, service, key } = await setup(t);
  const initial = createRequest(1, clock);
  const created = await commit(service, key, initial);
  const second = (await enroll(service)).deviceCredential;
  const candidates = [updateRequest(initial, created.version.revision, 2, clock), updateRequest(initial, created.version.revision, 3, clock)];
  const results = await Promise.all(candidates.map((mutation, index) => service.fetch(commitRequest(mutation, index === 0 ? key : second))));
  assert.deepEqual(results.map(({ status }) => status).sort(), [200, 409]);
  const acceptedResponse = results.find((response) => response.status === 200)!;
  await expectError(results.find((response) => response.status === 409)!, "revision_conflict");
  const accepted = await json(acceptedResponse, 200, parseCommitResponse);
  const winner = candidates.find(({ operationId }) => operationId === accepted.version.operationId)!;
  const winnerKey = winner === candidates[0] ? key : second;
  assert.equal(accepted.version.revision, created.version.revision + 1);

  const transport = new ControlledTransport((req) => service.fetch(req));
  const final = updateRequest(initial, accepted.version.revision, 4, clock);
  transport.dropNextResponse();
  await assert.rejects(transport.fetch(commitRequest(final, key)), /lost response/);
  await service.restart();
  const recovered = await commit(service, key, final);
  assert.deepEqual(await commit(service, winnerKey, winner), accepted);
  const reordered = Object.fromEntries(Object.entries(final).reverse());
  assert.deepEqual(await json(await service.fetch(request(endpoints.commits, { method: "POST", credential: key, body: reordered })), 200, parseCommitResponse), recovered);
  await expectError(await service.fetch(commitRequest({ ...winner, encryptedDescriptor: "Ag" }, winnerKey)), "operation_conflict");

  const revisions = [created.version.revision, accepted.version.revision, recovered.version.revision];
  assert.deepEqual((await changes(service, key)).changes.map(({ revision }) => revision), revisions);
  const snapshot = await json(await service.fetch(request(endpoints.snapshot, { credential: key })), 200, parseSnapshotPage);
  assert.deepEqual(snapshot.files, [recovered.version]);
  const history = await json(await service.fetch(request(endpoints.versions(initial.fileId), { credential: key })), 200, parseVersionsPage);
  assert.deepEqual(history.versions.map(({ revision }) => revision).sort((a, b) => a - b), revisions);

  clock.advance(protocolDefaults.operationReplayWindowMs + 1);
  await service.collectGarbage();
  await expectError(await service.fetch(commitRequest(final, key)), "stale_operation");
  await expectError(await service.fetch(commitRequest({ ...final, issuedAtMs: clock.now() }, key)), "operation_conflict");
  const stale = createRequest(999, new FakeClock());
  await expectError(await service.fetch(commitRequest(stale, key)), "stale_operation");
  const afterStale = await json(await service.fetch(request(endpoints.snapshot, { credential: key })), 200, parseSnapshotPage);
  assert.equal(afterStale.revision, recovered.version.revision);
});

test("rename, delete, restore and competing destination claims preserve file identity and namespace revisions", async (t) => {
  const { service, key } = await setup(t);
  const first = createRequest();
  const created = (await commit(service, key, first)).version;
  const other = createRequest(2);
  await expectError(await service.fetch(commitRequest({ ...other, pathTag: first.pathTag }, key)), "revision_conflict");
  await expectError(await service.fetch(commitRequest({ ...other, pathTag: first.pathTag, expectedNamespaceRevision: created.namespaceRevision }, key)), "name_conflict");
  const renamed = (await commit(service, key, {
    ...updateRequest(first, created.revision, 3), kind: "rename", pathTag: testTag(3), expectedNamespaceRevision: created.namespaceRevision,
  })).version;
  assert.equal(renamed.fileId, first.fileId);
  assert.ok(renamed.namespaceRevision > created.namespaceRevision);
  const deleted = (await commit(service, key, {
    ...updateRequest(first, renamed.revision, 4), kind: "delete", pathTag: null, blobs: [], expectedNamespaceRevision: renamed.namespaceRevision,
  })).version;
  assert.equal(deleted.kind, "delete");
  const recreated = (await commit(service, key, {
    ...createRequest(5), pathTag: testTag(3), expectedNamespaceRevision: deleted.namespaceRevision,
  })).version;
  assert.notEqual(recreated.fileId, deleted.fileId);
  const recovery = await json(await service.fetch(request(endpoints.snapshot, { credential: key })), 200, parseSnapshotPage);
  assert.deepEqual(recovery.files, [deleted, recreated]);
  const restore: CommitRequest = {
    ...updateRequest(first, deleted.revision, 6), kind: "restore", pathTag: testTag(3),
    expectedNamespaceRevision: recreated.namespaceRevision, restoredFromRevision: renamed.revision,
  };
  await expectError(await service.fetch(commitRequest(restore, key)), "name_conflict");
  const restored = (await commit(service, key, { ...restore, pathTag: testTag(6) })).version;
  assert.equal(restored.fileId, deleted.fileId);
  assert.equal(restored.restoredFromRevision, renamed.revision);
  assert.equal(restored.expectedFileRevision, deleted.revision);
  await expectError(await service.fetch(commitRequest(updateRequest(first, deleted.revision, 7), key)), "revision_conflict");
});

test("change traversal has a fixed bound and resumes from an immutable pinned snapshot after expiry", async (t) => {
  const { clock, service, key } = await setup(t);
  const first = createRequest();
  const one = (await commit(service, key, first)).version;
  const two = (await commit(service, key, { ...createRequest(2), expectedNamespaceRevision: one.namespaceRevision })).version;
  const page = await changes(service, key, "?afterRevision=0&limit=1");
  assert.equal(page.upperRevision, two.revision);
  assert.deepEqual(page.changes, [one]);
  assert.ok(page.nextCursor);
  assert.deepEqual((await changes(service, key, "?afterRevision=0&limit=1")).changes, page.changes);
  const three = (await commit(service, key, updateRequest(first, one.revision, 3))).version;
  const final = await changes(service, key, `?cursor=${page.nextCursor}`);
  assert.deepEqual(final, { generation: page.generation, upperRevision: two.revision, changes: [two], nextCursor: null });
  assert.deepEqual((await changes(service, key, `?afterRevision=${two.revision}`)).changes, [three]);

  clock.advance(protocolDefaults.feedRetentionMs + 1);
  const expired = await expectError(await service.fetch(request(`${endpoints.changes}?cursor=${page.nextCursor}`, { credential: key })), "cursor_expired");
  assert.ok(expired.snapshotCursor);
  const expiredResponse = await expectError(await service.fetch(request(`${endpoints.changes}?afterRevision=0`, { credential: key })), "cursor_expired");
  assert.ok(expiredResponse.snapshotCursor);
  const getSnapshot = async (cursor: string) =>
    json(await service.fetch(request(`${endpoints.snapshot}?cursor=${cursor}&limit=1`, { credential: key })), 200, parseSnapshotPage);
  const snapshot = await getSnapshot(expired.snapshotCursor);
  assert.equal(snapshot.revision, three.revision);
  assert.ok(snapshot.nextCursor);
  const four = (await commit(service, key, updateRequest(first, three.revision, 4, clock))).version;
  assert.deepEqual(await getSnapshot(expired.snapshotCursor), snapshot);
  const secondPage = await getSnapshot(snapshot.nextCursor);
  assert.equal(secondPage.snapshotId, snapshot.snapshotId);
  assert.equal(secondPage.revision, snapshot.revision);
  assert.equal(secondPage.nextCursor, null);
  assert.deepEqual([...snapshot.files, ...secondPage.files].map(({ revision }) => revision).sort((a, b) => a - b), [two.revision, three.revision]);
  assert.deepEqual((await changes(service, key, `?afterRevision=${snapshot.revision}`)).changes, [four]);
});

test("blob retries are immutable, only referenced data is readable, and reclamation rejects a racing commit", async (t) => {
  const { clock, service, key } = await setup(t);
  const bytes = new Uint8Array(20).fill(7);
  const blobId = testId(50_001);
  assert.equal((await stage(service, key, blobId, bytes)).status, 204);
  assert.equal((await stage(service, key, blobId, bytes)).status, 204);
  await expectError(await stage(service, key, blobId, new Uint8Array(20).fill(8)), "blob_conflict");
  await expectError(await service.fetch(request(endpoints.blob(blobId), { credential: key })), "not_found");
  const kept = testId(50_002);
  assert.equal((await stage(service, key, kept, bytes)).status, 204);
  await service.restart();
  const initial = { ...createRequest(1, clock), blobs: [{ id: kept, ciphertextBytes: bytes.length }] };
  const created = (await commit(service, key, initial)).version;
  clock.advance(protocolDefaults.stagedUploadLeaseMs + 1);
  const paused = service.pauseBlobReclamation(blobId);
  const collecting = service.collectGarbage();
  try {
    await Promise.race([paused.claimed, collecting.then(() => { throw new Error("Blob was never claimed"); })]);
    const stale = { ...createRequest(2, clock), expectedNamespaceRevision: created.namespaceRevision,
      blobs: [{ id: blobId, ciphertextBytes: bytes.length }] };
    await expectError(await service.fetch(commitRequest(stale, key)), "not_found");
  } finally {
    paused.release();
    await collecting;
  }
  assert.equal((await changes(service, key)).upperRevision, created.revision);
  const persisted = await service.fetch(request(endpoints.blob(kept), { credential: key }));
  assert.equal(persisted.status, 200);
  assert.deepEqual(new Uint8Array(await persisted.arrayBuffer()), bytes);
  await expectError(await stage(service, key, blobId, new Uint8Array(20).fill(8)), "blob_conflict");
  assert.equal((await stage(service, key, blobId, bytes)).status, 204);
});

test("garbage collection keeps retained and pinned ciphertext and reclaims it after all references expire", async (t) => {
  const { clock, service, key } = await setup(t);
  const blobId = testId(50_010);
  const bytes = new Uint8Array(20).fill(22);
  const limits = await json(await service.fetch(request(endpoints.limits, { credential: key })), 200, parseLimits);
  assert.equal((await stage(service, key, blobId, bytes)).status, 204);
  const initial = { ...createRequest(1, clock), blobs: [{ id: blobId, ciphertextBytes: bytes.length }] };
  const one = (await commit(service, key, initial)).version;
  const other = { ...createRequest(2, clock), expectedNamespaceRevision: one.namespaceRevision };
  await commit(service, key, other);

  clock.advance(limits.versionRetentionMs - Math.floor(limits.snapshotTtlMs / 2));
  const getBlob = () => service.fetch(request(endpoints.blob(blobId), { credential: key }));
  const snapshot = await json(await service.fetch(request(`${endpoints.snapshot}?limit=1`, { credential: key })), 200, parseSnapshotPage);
  assert.ok(snapshot.nextCursor);
  await commit(service, key, { ...updateRequest(initial, one.revision, 3, clock), blobs: [] });
  await service.collectGarbage();
  assert.equal((await getBlob()).status, 200);
  clock.advance(Math.floor(limits.snapshotTtlMs / 2) + 1);
  await service.collectGarbage();
  assert.equal((await getBlob()).status, 200);
  const resumed = await json(await service.fetch(request(`${endpoints.snapshot}?cursor=${snapshot.nextCursor}`, { credential: key })), 200, parseSnapshotPage);
  assert.equal(resumed.snapshotId, snapshot.snapshotId);
  assert.ok([...snapshot.files, ...resumed.files].some(({ blobs }) => blobs.some(({ id }) => id === blobId)));
  clock.advance(limits.snapshotTtlMs + limits.versionRetentionMs);
  await service.collectGarbage();
  await expectError(await getBlob(), "not_found");
});

test("invalid, unauthorized, unavailable, cross-vault and over-limit requests do not advance vault state", async (t) => {
  const { clock, service, key } = await setup(t, { maxVaultCiphertextBytes: 32 });
  const limits = await json(await service.fetch(request(endpoints.limits, { credential: key })), 200, parseLimits);
  assert.equal(limits.maxVaultCiphertextBytes, 32);
  assert.equal(limits.maxPlaintextFileBytes, 32 * 1024 * 1024);
  await expectError(await service.fetch(request(endpoints.changes)), "unauthenticated");
  await expectError(await service.fetch(request(`${endpoints.changes}?limit=1&limit=2`, { credential: key })), "invalid_input");
  await expectError(await service.fetch(request(endpoints.commits, { method: "POST", credential: key, body: { ...createRequest(), path: "secret.md" } })), "invalid_input");
  await expectError(await stage(service, key, testId(29_999), new Uint8Array(limits.maxCiphertextChunkBytes + 1)), "limit_exceeded");
  await expectError(await stage(service, key, testId(29_999), new Uint8Array(33)), "limit_exceeded");

  const foreign = await openService({ clock });
  t.after(() => foreign.close());
  const foreignKey = (await enroll(foreign)).deviceCredential;
  const foreignBlob = testId(30_000);
  assert.equal((await stage(foreign, foreignKey, foreignBlob, new Uint8Array(16))).status, 204);
  const withForeignBlob = { ...createRequest(1, clock), blobs: [{ id: foreignBlob, ciphertextBytes: 16 }] };
  await expectError(await service.fetch(commitRequest(withForeignBlob, key)), "not_found");
  await expectError(await service.fetch(commitRequest(createRequest(1, clock), foreignKey)), "unauthenticated");

  service.setStoreAvailable("metadata", false);
  await expectError(await service.fetch(request(endpoints.changes, { credential: key })), "unavailable");
  service.setStoreAvailable("metadata", true);
  service.setStoreAvailable("blobs", false);
  await expectError(await stage(service, key, testId(30_001), new Uint8Array(16)), "unavailable");
  service.setStoreAvailable("blobs", true);
  assert.equal((await changes(service, key)).upperRevision, 0);
  const staged = testId(30_002);
  assert.equal((await stage(service, key, staged, new Uint8Array(16))).status, 204);
  const localMutation = { ...createRequest(1, clock), blobs: [{ id: staged, ciphertextBytes: 16 }] };
  service.setStoreAvailable("blobs", false);
  await expectError(await service.fetch(commitRequest(localMutation, key)), "unavailable");
  assert.equal((await changes(service, key)).upperRevision, 0);
  service.setStoreAvailable("blobs", true);
  const accepted = await commit(service, key, localMutation);
  service.setStoreAvailable("blobs", false);
  assert.deepEqual(await commit(service, key, localMutation), accepted);
});

test("throttling advertises a retry hint and allows recovery after the limit window", async (t) => {
  const { clock, service, key } = await setup(t, { requestsPerMinute: 3 });
  let throttled: Response | undefined;
  for (let attempt = 0; attempt < 4; attempt++) {
    const response = await service.fetch(request(endpoints.changes, { credential: key }));
    if (response.status === 429) {
      throttled = response;
      break;
    }
    assert.equal(response.status, 200);
  }
  assert.ok(throttled);
  const error = await expectError(throttled, "throttled");
  assert.equal(throttled.headers.get("retry-after"), String(error.retryAfterSeconds));
  clock.advance(error.retryAfterSeconds! * 1000 + 1);
  assert.equal((await changes(service, key)).upperRevision, 0);
});
