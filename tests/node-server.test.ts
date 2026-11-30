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
import { createHttpServer, listen } from "../src/server/node/http.ts";
import { NodeWakeHub } from "../src/server/node/wake.ts";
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

test("trusted proxy isolates enrollment rate limits by forwarded client IP while untrusted mode ignores X-Forwarded-For", async (t) => {
  const directory = await dataDirectory(t);
  await provisionOwner(directory);
  const stores = await openStores(directory);
  t.after(() => stores.vault.close());
  const clock = new FakeClock();
  const service = new ProtocolService({ ...stores, now: clock.now, enrollmentRequestsPerMinute: 1 });
  const trusted = createHttpServer(service, undefined, undefined, true);
  const untrusted = createHttpServer(service, undefined, undefined, false);
  const trustedPort = await listen(trusted, "127.0.0.1", 0);
  const untrustedPort = await listen(untrusted, "127.0.0.1", 0);
  t.after(() => new Promise<void>((resolve) => trusted.close(() => resolve())));
  t.after(() => new Promise<void>((resolve) => untrusted.close(() => resolve())));

  const redeem = (port: number, forwarded: string) => fetch(`http://127.0.0.1:${port}${endpoints.redeem}`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-forwarded-for": forwarded },
    body: JSON.stringify({ invitation: testTag(99) }),
  });

  // Behind trusted proxy, different client IPs get independent buckets.
  assert.equal((await redeem(trustedPort, "198.51.100.1")).status, 409);
  assert.equal((await redeem(trustedPort, "198.51.100.1")).status, 429);
  assert.equal((await redeem(trustedPort, "198.51.100.2")).status, 409);

  // Without trustProxy, X-Forwarded-For is ignored and loopback shares one bucket.
  assert.equal((await redeem(untrustedPort, "203.0.113.1")).status, 409);
  assert.equal((await redeem(untrustedPort, "203.0.113.2")).status, 429);
});

test("Node WebSocket wake hub authenticates devices, broadcasts commits to peers only, answers pings, and disconnects revoked devices", async (t) => {
  const directory = await dataDirectory(t);
  const { ownerCredential } = await provisionOwner(directory);
  const stores = await openStores(directory);
  t.after(() => stores.vault.close());
  const clock = new FakeClock();
  const wakeHub = new NodeWakeHub();
  const service = new ProtocolService({
    ...stores,
    now: clock.now,
    onCommit: (event) => wakeHub.notifyCommit(event),
    onRevoke: (deviceId) => wakeHub.revokeDevice(deviceId),
  });
  const server = createHttpServer(service, undefined, undefined, false, wakeHub);
  const port = await listen(server, "127.0.0.1", 0);
  t.after(() => {
    wakeHub.closeAll();
    return new Promise<void>((resolve) => server.close(() => resolve()));
  });

  const enroll = async (initialize: boolean) => {
    const inv = parseInvitationResponse(await (await service.handle(request(endpoints.invitations, { method: "POST", credential: ownerCredential }))).json());
    const dev = parseRedeemResponse(await (await service.handle(request(endpoints.redeem, { method: "POST", body: { invitation: inv.invitation } }))).json());
    assert.equal((await service.handle(request(endpoints.confirmKey, { method: "POST", credential: dev.deviceCredential, body: { proof: testTag(44), initialize } }))).status, 204);
    return dev;
  };
  const devA = await enroll(true);
  const devB = await enroll(false);

  const openWs = (credential: string) => new Promise<{ ws: WebSocket; messages: string[]; closed: Promise<number> }>((resolve, reject) => {
    const ws = new WebSocket(`ws://127.0.0.1:${port}${endpoints.wake}`);
    const messages: string[] = [];
    const closed = new Promise<number>((res) => ws.addEventListener("close", (e) => res(e.code), { once: true }));
    ws.addEventListener("message", (e) => messages.push(String(e.data)));
    ws.addEventListener("open", () => {
      ws.send(JSON.stringify({ type: "auth", credential }));
      resolve({ ws, messages, closed });
    }, { once: true });
    ws.addEventListener("error", () => reject(new Error("WebSocket failed")), { once: true });
  });

  const nextMsg = (entry: { ws: WebSocket; messages: string[] }) => new Promise<string>((resolve) => {
    if (entry.messages.length > 0) { resolve(entry.messages.shift()!); return; }
    entry.ws.addEventListener("message", () => resolve(entry.messages.shift()!), { once: true });
  });

  // Invalid credential is rejected with 1008.
  const bad = await openWs(testTag(88));
  assert.equal(await bad.closed, 1008);

  // Valid devices receive ready (with peer count) + peer count updates + pong.
  const connA = await openWs(devA.deviceCredential);
  const readyA = JSON.parse(await nextMsg(connA)) as { type: string; revision: number; peers: number };
  assert.equal(readyA.type, "ready");
  assert.equal(readyA.revision, 0);
  assert.equal(readyA.peers, 0);

  const connB = await openWs(devB.deviceCredential);
  t.after(() => { connA.ws.close(); connB.ws.close(); });
  const readyB = JSON.parse(await nextMsg(connB)) as { type: string; revision: number; peers: number };
  assert.equal(readyB.type, "ready");
  assert.equal(readyB.peers, 1);

  const peersUpA = JSON.parse(await nextMsg(connA)) as { type: string; count: number };
  assert.equal(peersUpA.type, "peers");
  assert.equal(peersUpA.count, 1);

  connB.ws.send("ping");
  assert.equal(await nextMsg(connB), "pong");

  // Commit from device A notifies device B only, not device A.
  const commitRes = await service.handle(commitRequest(createRequest(1, clock), devA.deviceCredential));
  assert.equal(commitRes.status, 200);
  const wakeB = JSON.parse(await nextMsg(connB)) as { type: string; revision: number };
  assert.equal(wakeB.type, "changed");
  assert.equal(wakeB.revision, 1);
  assert.equal(connA.messages.length, 0);

  // Revoking device B closes its live WebSocket immediately with 1008 and notifies A that peers dropped to 0.
  const revokeRes = await service.handle(request(endpoints.device(devB.deviceId), { method: "DELETE", credential: ownerCredential }));
  assert.equal(revokeRes.status, 204);
  assert.equal(await connB.closed, 1008);
  const goneOrPeers1 = JSON.parse(await nextMsg(connA)) as { type: string; count?: number };
  const goneOrPeers2 = JSON.parse(await nextMsg(connA)) as { type: string; count?: number };
  const types = new Set([goneOrPeers1.type, goneOrPeers2.type]);
  assert.ok(types.has("presence_gone") && types.has("peers"));
  const peersDown = goneOrPeers1.type === "peers" ? goneOrPeers1 : goneOrPeers2;
  assert.equal(peersDown.count, 0);
});
