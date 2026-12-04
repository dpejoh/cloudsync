import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fetchServerInfo, signupUser } from "../src/client/api.ts";
import type { VaultTransport } from "../src/client/api.ts";
import { VaultCrypto } from "../src/client/crypto.ts";
import { PortablePaths } from "../src/client/paths.ts";
import { newVaultKey, prepareAccountSetup } from "../src/plugin/key-wrap.ts";
import { createHttpServer, listen } from "../src/server/node/http.ts";
import { openStores, provisionOwner } from "../src/server/node/runtime.ts";
import { NodeVaultManager } from "../src/server/node/vault-manager.ts";

function localHttpTransport(port: number): VaultTransport {
  return (request) => {
    const url = new URL(request.url);
    url.protocol = "http:";
    url.hostname = "127.0.0.1";
    url.port = String(port);
    const init: RequestInit & { duplex?: "half" } = {
      method: request.method,
      headers: request.headers,
    };
    if (request.body !== null) {
      init.body = request.body;
      init.duplex = "half";
    }
    return fetch(new Request(url, init));
  };
}

async function makeSignupPayload(username: string, password: string, inviteCode?: string) {
  const masterKey = newVaultKey();
  const vaultId = crypto.randomUUID();
  const { setup } = await prepareAccountSetup(masterKey, vaultId, password);
  const cryptoEngine = await VaultCrypto.importKey(vaultId, masterKey, new PortablePaths());
  const keyProof = await cryptoEngine.bootstrapProof();
  return {
    ...(inviteCode ? { inviteCode } : {}),
    username,
    vaultId,
    keyProof,
    ...setup,
    deviceName: "Test Device",
  };
}

test("Server Web GUI, admin portal auth, registration modes (invite/open/closed), and same-origin CORS work end-to-end", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "cloudsync-admin-"));
  await provisionOwner(dir);
  const stores = await openStores(dir);
  const setupToken = "bootstrap-secret-42";
  const manager = new NodeVaultManager({
    directory: dir,
    primaryVault: stores.vault,
    primaryBlobs: stores.blobs,
    setupToken,
  });
  const server = createHttpServer(manager, undefined, undefined, false, manager);
  const port = await listen(server, "127.0.0.1", 0);
  const baseHttp = `http://127.0.0.1:${port}`;
  const origin = `https://127.0.0.1:${port}`;
  const transport = localHttpTransport(port);

  t.after(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    manager.close();
    await rm(dir, { recursive: true, force: true });
  });

  // 1. Web UI pages render with strict security headers
  for (const path of ["/", "/admin", "/join"]) {
    const res = await fetch(`${baseHttp}${path}`);
    assert.equal(res.status, 200);
    assert.match(res.headers.get("content-type") ?? "", /text\/html/);
    assert.equal(res.headers.get("x-frame-options"), "DENY");
    assert.match(res.headers.get("content-security-policy") ?? "", /frame-ancestors 'none'/);
    const html = await res.text();
    assert.ok(html.includes("CloudSync"));
  }

  // 2. Public server info reflects unconfigured state and same-origin CORS works while third-party origin is rejected
  const infoBefore = await fetchServerInfo(origin, transport);
  assert.equal(infoBefore.adminConfigured, false);
  assert.equal(infoBefore.setupTokenRequired, true);
  assert.equal(infoBefore.registrationMode, "invite");

  const sameOriginRes = await fetch(`${baseHttp}/v1/server/info`, {
    headers: { origin: baseHttp },
  });
  assert.equal(sameOriginRes.status, 200);
  assert.equal(sameOriginRes.headers.get("access-control-allow-origin"), baseHttp);

  const evilOriginRes = await fetch(`${baseHttp}/v1/server/info`, {
    headers: { origin: "https://evil.example" },
  });
  assert.equal(evilOriginRes.status, 403);

  // 3. First-time admin setup requires matching setupToken and locks permanently once completed
  const badTokenRes = await fetch(`${baseHttp}/v1/admin/setup`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ username: "admin", password: "super-strong-admin-pass", setupToken: "wrong" }),
  });
  assert.equal(badTokenRes.status, 403);

  const setupRes = await fetch(`${baseHttp}/v1/admin/setup`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      username: "admin",
      password: "super-strong-admin-pass",
      setupToken,
      registrationMode: "invite",
      defaultQuotaBytes: 512 * 1024 * 1024,
      maxUsers: 2,
    }),
  });
  assert.equal(setupRes.status, 201);
  const setupSession = await setupRes.json() as { token: string; username: string; expiresAtMs: number };
  assert.equal(setupSession.username, "admin");
  assert.ok(setupSession.token.length >= 32);

  // Second setup attempt is rejected
  const secondSetup = await fetch(`${baseHttp}/v1/admin/setup`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ username: "admin2", password: "another-strong-password", setupToken }),
  });
  assert.equal(secondSetup.status, 403);

  // 4. Admin login rejects bad password, accepts valid password, and logout revokes token
  const badLogin = await fetch(`${baseHttp}/v1/admin/login`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ username: "admin", password: "wrong-password-1234" }),
  });
  assert.equal(badLogin.status, 401);

  const loginRes = await fetch(`${baseHttp}/v1/admin/login`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ username: "admin", password: "super-strong-admin-pass" }),
  });
  assert.equal(loginRes.status, 200);
  const session = await loginRes.json() as { token: string; username: string };

  const logoutRes = await fetch(`${baseHttp}/v1/admin/logout`, {
    method: "POST",
    headers: { authorization: `Bearer ${setupSession.token}` },
  });
  assert.equal(logoutRes.status, 204);

  const afterLogout = await fetch(`${baseHttp}/v1/admin/config`, {
    headers: { authorization: `Bearer ${setupSession.token}` },
  });
  assert.equal(afterLogout.status, 401);

  // 5. Invite creation, listing, and revocation via admin session token
  const invRes = await fetch(`${baseHttp}/v1/admin/invites`, {
    method: "POST",
    headers: { authorization: `Bearer ${session.token}`, "content-type": "application/json" },
    body: JSON.stringify({ expiresInHours: 24 }),
  });
  assert.equal(invRes.status, 201);
  const inv = await invRes.json() as { inviteId: string; inviteCode: string; quotaBytes: number };
  assert.equal(inv.quotaBytes, 512 * 1024 * 1024);

  const invListRes = await fetch(`${baseHttp}/v1/admin/invites`, {
    headers: { authorization: `Bearer ${session.token}` },
  });
  assert.equal(invListRes.status, 200);
  const invList = await invListRes.json() as { invites: { inviteId: string }[] };
  assert.equal(invList.invites.length, 1);
  assert.equal(invList.invites[0]!.inviteId, inv.inviteId);

  const delInv = await fetch(`${baseHttp}/v1/admin/invites/${inv.inviteId}`, {
    method: "DELETE",
    headers: { authorization: `Bearer ${session.token}` },
  });
  assert.equal(delInv.status, 204);

  // Revoked invite is rejected on signup; missing invite in invite-only mode is also rejected
  await assert.rejects(signupUser(origin, await makeSignupPayload("alice", "alice-strong-pass-1", inv.inviteCode), transport), /invitation_invalid/);
  await assert.rejects(signupUser(origin, await makeSignupPayload("alice", "alice-strong-pass-1"), transport), /invitation_invalid/);

  // 6. Switching to open mode allows signup without invite code and enforces maxUsers cap (2)
  const patchOpen = await fetch(`${baseHttp}/v1/admin/config`, {
    method: "PATCH",
    headers: { authorization: `Bearer ${session.token}`, "content-type": "application/json" },
    body: JSON.stringify({ registrationMode: "open", defaultQuotaBytes: 256 * 1024 * 1024, maxUsers: 2 }),
  });
  assert.equal(patchOpen.status, 200);

  const infoOpen = await fetchServerInfo(origin, transport);
  assert.equal(infoOpen.adminConfigured, true);
  assert.equal(infoOpen.registrationMode, "open");
  assert.equal(infoOpen.defaultQuotaBytes, 256 * 1024 * 1024);

  const u1 = await signupUser(origin, await makeSignupPayload("alice", "alice-strong-pass-1"), transport);
  assert.equal(u1.username, "alice");
  assert.equal(u1.quotaBytes, 256 * 1024 * 1024);

  const u2 = await signupUser(origin, await makeSignupPayload("bob", "bob-strong-password-2"), transport);
  assert.equal(u2.username, "bob");

  // Third user blocked by maxUsers = 2
  await assert.rejects(signupUser(origin, await makeSignupPayload("carol", "carol-strong-pass-3"), transport), /limit_exceeded/);

  // 7. Switching to closed mode blocks all signups even if maxUsers is lifted
  const patchClosed = await fetch(`${baseHttp}/v1/admin/config`, {
    method: "PATCH",
    headers: { authorization: `Bearer ${session.token}`, "content-type": "application/json" },
    body: JSON.stringify({ registrationMode: "closed", maxUsers: null }),
  });
  assert.equal(patchClosed.status, 200);
  await assert.rejects(signupUser(origin, await makeSignupPayload("carol", "carol-strong-pass-3"), transport), /forbidden/);
});
