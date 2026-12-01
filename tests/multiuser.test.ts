import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  VaultApi, fetchAuthParams, loginWithPassword, signupUser,
} from "../src/client/api.ts";
import type { VaultTransport } from "../src/client/api.ts";
import { VaultCrypto } from "../src/client/crypto.ts";
import { PortablePaths } from "../src/client/paths.ts";
import {
  createPairingBundle, deriveAccountKeys, deriveVaultKey, encryptVaultName,
  parsePairingBundle, prepareAccountSetup, unwrapMasterKeyFromServer,
} from "../src/plugin/key-wrap.ts";
import { createHttpServer, listen } from "../src/server/node/http.ts";
import { openStores, provisionOwner } from "../src/server/node/runtime.ts";
import { NodeVaultManager } from "../src/server/node/vault-manager.ts";
import { newSecret } from "../src/server/crypto.ts";

function waitForClose(ws: WebSocket): Promise<number> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("Timed out waiting for WebSocket close")), 4_000);
    ws.addEventListener("close", (event) => {
      clearTimeout(timer);
      resolve(event.code);
    }, { once: true });
  });
}

test("multi-user hosting isolates tenants, enforces single-use invites & quotas, prevents enumeration, and supports admin control", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "cloudsync-mu-"));
  const { ownerCredential, vaultId: rootVaultId } = await provisionOwner(directory);
  const stores = await openStores(directory);
  const manager = new NodeVaultManager({
    directory,
    primaryVault: stores.vault,
    primaryBlobs: stores.blobs,
  });
  const server = createHttpServer(manager, undefined, undefined, false, manager);
  const port = await listen(server, "127.0.0.1", 0);
  t.after(async () => {
    manager.closeAllWake();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    manager.close();
    await rm(directory, { recursive: true, force: true });
  });

  const origin = "https://sync.example.test";
  const httpTransport: VaultTransport = (req) => {
    const target = new URL(req.url);
    return fetch(new Request(`http://127.0.0.1:${port}${target.pathname}${target.search}`, {
      method: req.method,
      headers: req.headers,
      body: req.body,
      ...(req.body ? { duplex: "half" } : {}),
    } as RequestInit));
  };

  // Root owner admin API
  const adminApi = new VaultApi(origin, ownerCredential, httpTransport);

  // 1. Anti-enumeration: unknown username returns deterministic fake 200 auth params and 401 on login
  const probe1 = await fetchAuthParams(origin, httpTransport, "nobody-here");
  const probe2 = await fetchAuthParams(origin, httpTransport, "nobody-here");
  assert.equal(probe1.configured, true);
  assert.equal(probe1.vaultId, probe2.vaultId);
  assert.equal(probe1.authSalt, probe2.authSalt);
  await assert.rejects(
    loginWithPassword(origin, { authSecret: newSecret(), deviceName: "Probe" }, httpTransport, "nobody-here"),
    /unauthenticated/,
  );

  // 2. Owner issues two user invites with distinct quotas
  const aliceQuota = 5 * 1024 * 1024;
  const bobQuota = 2 * 1024 * 1024;
  const inviteAlice = await adminApi.createUserInvite({ quotaBytes: aliceQuota, expiresInHours: 24 });
  const inviteBob = await adminApi.createUserInvite({ quotaBytes: bobQuota, expiresInHours: 24 });

  // 3. Alice signs up with her invite code
  const aliceKey = VaultCrypto.generateKey();
  const alicePrimaryId = crypto.randomUUID();
  const aliceSetup = await prepareAccountSetup(aliceKey, alicePrimaryId, "alice-strong-pass-123");
  const alicePaths = new PortablePaths();
  const aliceCrypto = await VaultCrypto.importKey(alicePrimaryId, aliceKey, alicePaths);
  const aliceSignup = await signupUser(origin, {
    inviteCode: inviteAlice.inviteCode,
    username: "Alice.Notes",
    vaultId: alicePrimaryId,
    keyProof: await aliceCrypto.bootstrapProof(),
    ...aliceSetup.setup,
    deviceName: "Alice Laptop",
  }, httpTransport);
  assert.equal(aliceSignup.username, "alice.notes");
  assert.equal(aliceSignup.quotaBytes, aliceQuota);

  // Reusing Alice's single-use invite fails
  await assert.rejects(signupUser(origin, {
    inviteCode: inviteAlice.inviteCode,
    username: "evil",
    vaultId: crypto.randomUUID(),
    keyProof: await aliceCrypto.bootstrapProof(),
    ...aliceSetup.setup,
  }, httpTransport), /invitation_invalid/);

  // 4. Bob signs up with his invite
  const bobKey = VaultCrypto.generateKey();
  const bobPrimaryId = crypto.randomUUID();
  const bobSetup = await prepareAccountSetup(bobKey, bobPrimaryId, "bob-strong-pass-456");
  const bobCrypto = await VaultCrypto.importKey(bobPrimaryId, bobKey, alicePaths);
  const bobSignup = await signupUser(origin, {
    inviteCode: inviteBob.inviteCode,
    username: "bob",
    vaultId: bobPrimaryId,
    keyProof: await bobCrypto.bootstrapProof(),
    ...bobSetup.setup,
    deviceName: "Bob Phone",
  }, httpTransport);
  assert.equal(bobSignup.username, "bob");

  // Duplicate username blocked without consuming another invite
  const inviteExtra = await adminApi.createUserInvite({ quotaBytes: bobQuota });
  await assert.rejects(signupUser(origin, {
    inviteCode: inviteExtra.inviteCode,
    username: "ALICE.NOTES",
    vaultId: crypto.randomUUID(),
    keyProof: await bobCrypto.bootstrapProof(),
    ...bobSetup.setup,
  }, httpTransport), /name_conflict/);

  // 5. Alice uploads a note to her primary vault AND creates a secondary vault
  const aliceApi = new VaultApi(origin, aliceSignup.deviceCredential, httpTransport, undefined, "alice.notes");
  const encName = await encryptVaultName(aliceKey, alicePrimaryId, "Alice Main");
  await aliceApi.updateVaultName(alicePrimaryId, encName);
  const aliceSecId = crypto.randomUUID();
  const encSecName = await encryptVaultName(aliceKey, aliceSecId, "Alice Work");
  await aliceApi.createVault(encSecName, aliceSecId);
  const aliceSecKey = await deriveVaultKey(aliceKey, alicePrimaryId, aliceSecId);
  const aliceSecApi = new VaultApi(origin, aliceSignup.deviceCredential, httpTransport, aliceSecId, "alice.notes");
  const aliceSecCrypto = await VaultCrypto.importKey(aliceSecId, aliceSecKey, alicePaths);
  await aliceSecApi.confirmKey(await aliceSecCrypto.bootstrapProof(), true);

  const sealed = await aliceCrypto.seal({
    fileId: crypto.randomUUID(),
    versionId: crypto.randomUUID(),
    operationId: crypto.randomUUID(),
    issuedAtMs: Date.now(),
    kind: "create",
    expectedFileRevision: null,
    expectedNamespaceRevision: 0,
  }, "secret.md", new TextEncoder().encode("Alice confidential note"));
  for (const chunk of sealed.chunks) await aliceApi.upload(chunk.id, chunk.bytes);
  await aliceApi.commit(sealed.request);

  // Tenant isolation: Alice credential is rejected on Bob's route and root route, and vice versa
  const bobTokenOnAlice = new VaultApi(origin, bobSignup.deviceCredential, httpTransport, undefined, "alice.notes");
  await assert.rejects(bobTokenOnAlice.listVaults(), /unauthenticated/);
  const aliceTokenOnRoot = new VaultApi(origin, aliceSignup.deviceCredential, httpTransport);
  await assert.rejects(aliceTokenOnRoot.listVaults(), /unauthenticated/);

  // 6. Alice logs in from a 2nd device using only username + password
  const aliceParams = await fetchAuthParams(origin, httpTransport, "alice.notes");
  assert.equal(aliceParams.vaultId, alicePrimaryId);
  const derivedAlice = await deriveAccountKeys("alice-strong-pass-123", aliceParams.authSalt);
  const aliceLogin = await loginWithPassword(origin, {
    authSecret: derivedAlice.authSecret,
    deviceName: "Alice Phone",
  }, httpTransport, "alice.notes");
  const unwrappedKey = await unwrapMasterKeyFromServer(aliceLogin.wrappedMasterKey, aliceLogin.vaultId, derivedAlice.wrapKey, "account");
  assert.deepEqual(unwrappedKey, aliceKey);

  // Pairing bundle preserves optional username
  const bundle = createPairingBundle({
    origin,
    invitation: newSecret(),
    recoveryKit: "cloudsync-recovery-v1.stub",
    vaultId: aliceSecId,
    username: "alice.notes",
  });
  const parsedBundle = parsePairingBundle(bundle);
  assert.equal(parsedBundle.username, "alice.notes");
  assert.equal(parsedBundle.vaultId, aliceSecId);

  // 7. WebSocket wake for Alice connects, then disabling Alice kicks WebSocket & blocks API immediately
  const aliceWs = new WebSocket(`ws://127.0.0.1:${port}/v1/u/alice.notes/vault/wake`);
  await new Promise<void>((resolve, reject) => {
    aliceWs.addEventListener("open", () => {
      aliceWs.send(JSON.stringify({ type: "auth", credential: aliceSignup.deviceCredential }));
    }, { once: true });
    aliceWs.addEventListener("message", (event) => {
      const msg = JSON.parse(String(event.data)) as { type: string };
      if (msg.type === "ready") resolve();
    }, { once: true });
    aliceWs.addEventListener("error", () => reject(new Error("WS failed")), { once: true });
  });
  const wsClosed = waitForClose(aliceWs);

  const usersList = await adminApi.listUsers();
  assert.equal(usersList.users.length, 2);
  const listedAlice = usersList.users.find((u) => u.username === "alice.notes")!;
  assert.equal(listedAlice.vaultCount, 2);
  assert.ok(listedAlice.usedBytes > 0);

  const disabledAlice = await adminApi.updateUser("alice.notes", { quotaBytes: 8 * 1024 * 1024, disabled: true });
  assert.ok(disabledAlice.disabledAtMs !== null);
  assert.equal(disabledAlice.quotaBytes, 8 * 1024 * 1024);
  assert.equal(await wsClosed, 1008);
  await assert.rejects(aliceApi.listVaults(), /forbidden/);

  // Re-enabling Alice restores access with updated 8 MiB quota
  const reenabled = await adminApi.updateUser("alice.notes", { disabled: false });
  assert.equal(reenabled.disabledAtMs, null);
  const aliceLimits = await aliceApi.limits();
  assert.equal(aliceLimits.maxVaultCiphertextBytes, 8 * 1024 * 1024);

  // 8. Owner claims primary admin username; legacy /v1/* still resolves cleanly alongside /v1/u/owner/*
  const claimed = await adminApi.claimUsername("dpejoh");
  assert.equal(claimed.isPrimary, true);
  assert.equal(claimed.userId, rootVaultId);
  const paramsRoot = await fetchAuthParams(origin, httpTransport);
  const paramsUser = await fetchAuthParams(origin, httpTransport, "dpejoh");
  assert.equal(paramsRoot.vaultId, rootVaultId);
  assert.equal(paramsUser.vaultId, rootVaultId);
});
