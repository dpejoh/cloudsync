import assert from "node:assert/strict";
import { mkdtemp, rename, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import type { TestContext } from "node:test";
import { endpoints, protocolDefaults } from "../src/protocol/v1.ts";
import { parseErrorResponse, parseInvitationResponse, parseRedeemResponse } from "../src/protocol/validation.ts";
import { digest } from "../src/server/crypto.ts";
import { openStores, provisionOwner } from "../src/server/node/runtime.ts";
import { ProtocolService } from "../src/server/service.ts";
import { openService } from "./fixtures/node-service.ts";
import { FakeClock, commitRequest, createRequest, request, testId, testTag } from "./fixtures/protocol.ts";

async function dataDirectory(t: TestContext): Promise<string> {
  const directory = await mkdtemp(join(tmpdir(), "cloudsync-node-test-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  return directory;
}

test("a crash after immutable installation and before the ready marker requires retry before metadata can reference it", async (t) => {
  const directory = await dataDirectory(t);
  const { ownerCredential } = await provisionOwner(directory);
  const clock = new FakeClock();
  const bytes = new Uint8Array(20).fill(13);
  const partial = await openStores(directory);
  const blob = { id: testId(10), objectKey: testId(11), ciphertextBytes: bytes.byteLength, digest: await digest(bytes) };
  try {
    const staged = partial.vault.beginStage(blob, clock.now());
    assert.equal(staged.ready, false);
    await partial.blobs.install(staged.objectKey, bytes);
  } finally {
    partial.vault.close();
  }

  const stores = await openStores(directory);
  try {
    const service = new ProtocolService({ ...stores, now: clock.now });
    const issue = await service.handle(request(endpoints.invitations, { method: "POST", credential: ownerCredential }));
    const { invitation } = parseInvitationResponse(await issue.json());
    const redeem = await service.handle(request(endpoints.redeem, { method: "POST", body: { invitation } }));
    const { deviceCredential } = parseRedeemResponse(await redeem.json());
    assert.equal((await service.handle(request(endpoints.confirmKey, { method: "POST", credential: deviceCredential,
      body: { proof: testTag(33), initialize: true } }))).status, 204);
    const initial = { ...createRequest(1, clock), blobs: [{ id: blob.id, ciphertextBytes: bytes.byteLength }] };
    const rejected = await service.handle(commitRequest(initial, deviceCredential));
    assert.deepEqual(parseErrorResponse(await rejected.json(), rejected.status), { error: "not_found" });
    assert.equal((await service.handle(request(endpoints.blob(blob.id), { method: "PUT", credential: deviceCredential, body: bytes }))).status, 204);
    assert.equal((await service.handle(commitRequest(initial, deviceCredential))).status, 200);
    const stored = await service.handle(request(endpoints.blob(blob.id), { credential: deviceCredential }));
    assert.deepEqual(new Uint8Array(await stored.arrayBuffer()), bytes);

    await stores.blobs.remove(blob.objectKey);
    const damaged = await service.handle(request(endpoints.blob(blob.id), { credential: deviceCredential }));
    assert.deepEqual(parseErrorResponse(await damaged.json(), damaged.status), { error: "unavailable" });
  } finally {
    stores.vault.close();
  }
});

test("opening an initialized vault with a missing blob directory fails rather than creating an empty replacement", async (t) => {
  const directory = await dataDirectory(t);
  await provisionOwner(directory);
  await rename(join(directory, "blobs"), join(directory, "detached-blobs"));
  await assert.rejects(openStores(directory), { code: "ENOENT" });
});

test("the HTTP upload size cap also applies when no Content-Length is sent", async (t) => {
  const fixture = await openService({ clock: new FakeClock() });
  t.after(() => fixture.close());
  const issue = await fixture.fetch(request(endpoints.invitations, { method: "POST", credential: fixture.ownerCredential }));
  const { invitation } = parseInvitationResponse(await issue.json());
  const redeem = await fixture.fetch(request(endpoints.redeem, { method: "POST", body: { invitation } }));
  const { deviceCredential } = parseRedeemResponse(await redeem.json());
  assert.equal((await fixture.fetch(request(endpoints.confirmKey, { method: "POST", credential: deviceCredential,
    body: { proof: testTag(33), initialize: true } }))).status, 204);
  const body = new ReadableStream({
    start(controller) {
      controller.enqueue(new Uint8Array(protocolDefaults.maxCiphertextChunkBytes));
      controller.enqueue(new Uint8Array(1));
      controller.close();
    },
  });
  const options: RequestInit & { duplex: "half" } = {
    method: "PUT", duplex: "half", body,
    headers: { authorization: `Bearer ${deviceCredential}`, "content-type": "application/octet-stream" },
  };
  const response = await fixture.fetch(new Request(new URL(endpoints.blob(testId(7)), "https://cloudsync.test"), options));
  assert.deepEqual(parseErrorResponse(await response.json(), response.status), { error: "limit_exceeded" });
});

test("the browser transport supports Obsidian preflight without reflecting arbitrary origins", async (t) => {
  const fixture = await openService({ clock: new FakeClock() });
  t.after(() => fixture.close());
  const origin = "app://obsidian.md";
  const url = new URL(endpoints.commits, "https://cloudsync.test");
  const check = (site: string, headers = "authorization, content-type") => fixture.fetch(new Request(url, { method: "OPTIONS",
    headers: { origin: site, "access-control-request-method": "POST", "access-control-request-headers": headers } }));
  const accepted = await check(origin);
  assert.equal(accepted.status, 204);
  assert.equal(accepted.headers.get("access-control-allow-origin"), origin);
  assert.equal(accepted.headers.get("access-control-allow-credentials"), null);
  assert.equal(accepted.headers.get("vary"), "Origin");
  const blocked = await check("https://unrelated.test");
  assert.equal(blocked.status, 403);
  assert.equal(blocked.headers.get("access-control-allow-origin"), null);
  assert.equal((await check(origin, "authorization, x-unrelated")).status, 403);
  const denied = await fixture.fetch(new Request(new URL(endpoints.changes, "https://cloudsync.test"), { headers: { origin } }));
  assert.equal(denied.status, 401);
  assert.equal(denied.headers.get("access-control-allow-origin"), origin);
});
