import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { VaultApi, redeemDevice } from "../src/client/api.ts";
import { VaultCrypto } from "../src/client/crypto.ts";
import { PortablePaths } from "../src/client/paths.ts";
import {
  createPairingBundle, createRecoveryKit, decryptVaultName, deriveVaultKey, encryptVaultName,
  parsePairingBundle,
} from "../src/plugin/key-wrap.ts";
import { derivePresenceKey, openPresence, quickDocHash, sealPresence } from "../src/plugin/presence.ts";
import { createHttpServer, listen } from "../src/server/node/http.ts";
import { openStores, provisionOwner } from "../src/server/node/runtime.ts";
import { NodeVaultManager } from "../src/server/node/vault-manager.ts";
import { newSecret } from "../src/server/crypto.ts";

function waitForMessage(ws: WebSocket, predicate?: (data: string) => boolean): Promise<string> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("Timed out waiting for WebSocket message")), 4_000);
    const onMessage = (event: MessageEvent) => {
      const text = String(event.data);
      if (!predicate || predicate(text)) {
        clearTimeout(timer);
        ws.removeEventListener("message", onMessage);
        resolve(text);
      }
    };
    ws.addEventListener("message", onMessage);
    ws.addEventListener("close", () => {
      clearTimeout(timer);
      reject(new Error("WebSocket closed before expected message"));
    }, { once: true });
  });
}

function waitForClose(ws: WebSocket): Promise<number> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("Timed out waiting for WebSocket close")), 4_000);
    ws.addEventListener("close", (event) => {
      clearTimeout(timer);
      resolve(event.code);
    }, { once: true });
  });
}

test("derived vault keys, encrypted vault names, and pairing bundles round-trip cleanly", async () => {
  const masterKey = VaultCrypto.generateKey();
  const primaryId = crypto.randomUUID();
  const secondaryId = crypto.randomUUID();

  const kPrimary = await deriveVaultKey(masterKey, primaryId, primaryId);
  const kSecondaryA = await deriveVaultKey(masterKey, primaryId, secondaryId);
  const kSecondaryB = await deriveVaultKey(masterKey, primaryId, secondaryId);
  assert.deepEqual(kPrimary, masterKey);
  assert.deepEqual(kSecondaryA, kSecondaryB);
  assert.notDeepEqual(kSecondaryA, masterKey);

  const encrypted = await encryptVaultName(masterKey, secondaryId, "Work Notes");
  assert.equal(await decryptVaultName(masterKey, secondaryId, encrypted), "Work Notes");
  assert.equal(await decryptVaultName(masterKey, primaryId, encrypted), null);
  const wrongKey = VaultCrypto.generateKey();
  assert.equal(await decryptVaultName(wrongKey, secondaryId, encrypted), null);

  const kit = await createRecoveryKit(primaryId, masterKey, "strong passphrase");
  const rawBundle = createPairingBundle({
    origin: "https://sync.example.test",
    invitation: newSecret(),
    recoveryKit: kit,
    vaultId: secondaryId,
  });
  assert.ok(rawBundle.startsWith("cloudsync-pair-v1."));
  const parsed = parsePairingBundle(rawBundle);
  assert.equal(parsed.origin, "https://sync.example.test");
  assert.equal(parsed.recoveryKit, kit);
  assert.equal(parsed.vaultId, secondaryId);
});

test("NodeVaultManager isolates secondary vaults, names, WebSocket wakes, and revokes across all vaults", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "cloudsync-mv-"));
  const { ownerCredential, vaultId: primaryId } = await provisionOwner(directory);
  const stores = await openStores(directory);
  const manager = new NodeVaultManager({
    directory,
    primaryVault: stores.vault,
    primaryBlobs: stores.blobs,
  });
  const server = createHttpServer(manager, undefined, undefined, false, manager);
  const port = await listen(server, "127.0.0.1", 0);
  const origin = "https://sync.local.test";
  const httpOrigin = `http://127.0.0.1:${port}`;
  const wsOrigin = `ws://127.0.0.1:${port}`;
  const transport = (input: Request) => {
    const u = new URL(input.url);
    return fetch(new Request(new URL(u.pathname + u.search, httpOrigin), input));
  };

  t.after(async () => {
    manager.closeAllWake();
    await new Promise<void>((resolve, reject) => server.close((err) => err ? reject(err) : resolve()));
    manager.close();
    await rm(directory, { recursive: true, force: true });
  });

  const ownerApi = new VaultApi(origin, ownerCredential, transport);
  const inv1 = await ownerApi.issueInvitation();
  const inv2 = await ownerApi.issueInvitation();
  const dev1 = await redeemDevice(origin, inv1.invitation, transport, "Laptop");
  const dev2 = await redeemDevice(origin, inv2.invitation, transport, "Phone");
  assert.equal(dev1.vaultId, primaryId);

  const { devices } = await ownerApi.listDevices();
  assert.equal(devices.length, 2);
  assert.equal(devices.find((d) => d.deviceId === dev1.deviceId)?.deviceName, "Laptop");
  assert.equal(devices.find((d) => d.deviceId === dev2.deviceId)?.deviceName, "Phone");

  const paths = new PortablePaths();
  const masterKey = VaultCrypto.generateKey();
  const primaryApi1 = new VaultApi(origin, dev1.deviceCredential, transport);
  const primaryApi2 = new VaultApi(origin, dev2.deviceCredential, transport);
  const primaryCrypto = await VaultCrypto.importKey(primaryId, masterKey, paths);
  const primaryProof = await primaryCrypto.bootstrapProof();
  await primaryApi1.confirmKey(primaryProof, true);
  await primaryApi2.confirmKey(primaryProof, false);

  const encPrimaryName = await encryptVaultName(masterKey, primaryId, "Personal");
  const renamed = await primaryApi1.updateVaultName(primaryId, encPrimaryName);
  assert.equal(renamed.encryptedName, encPrimaryName);

  const secondaryId = crypto.randomUUID();
  const encSecondaryName = await encryptVaultName(masterKey, secondaryId, "Work");
  const created = await primaryApi1.createVault(encSecondaryName, secondaryId);
  assert.equal(created.vaultId, secondaryId);
  assert.equal(created.encryptedName, encSecondaryName);

  const { vaults: listed } = await primaryApi2.listVaults();
  assert.equal(listed.length, 2);
  assert.equal(await decryptVaultName(masterKey, primaryId, listed[0]!.encryptedName!), "Personal");
  assert.equal(await decryptVaultName(masterKey, secondaryId, listed[1]!.encryptedName!), "Work");

  const secondaryKey = await deriveVaultKey(masterKey, primaryId, secondaryId);
  const secondaryCrypto = await VaultCrypto.importKey(secondaryId, secondaryKey, paths);
  const secondaryProof = await secondaryCrypto.bootstrapProof();
  const secondaryApi1 = new VaultApi(origin, dev1.deviceCredential, transport, secondaryId);
  const secondaryApi2 = new VaultApi(origin, dev2.deviceCredential, transport, secondaryId);
  await secondaryApi1.confirmKey(secondaryProof, true);
  await secondaryApi2.confirmKey(secondaryProof, false);

  // Connect dev2 to BOTH primary and secondary wake WebSockets
  const wsPrimary = new WebSocket(`${wsOrigin}/v1/vault/wake`);
  const wsSecondary = new WebSocket(`${wsOrigin}/v1/vaults/${secondaryId}/wake`);
  await Promise.all([
    new Promise<void>((res, rej) => { wsPrimary.addEventListener("open", () => res(), { once: true }); wsPrimary.addEventListener("error", rej, { once: true }); }),
    new Promise<void>((res, rej) => { wsSecondary.addEventListener("open", () => res(), { once: true }); wsSecondary.addEventListener("error", rej, { once: true }); }),
  ]);
  const pReady = waitForMessage(wsPrimary);
  const sReady = waitForMessage(wsSecondary);
  wsPrimary.send(JSON.stringify({ type: "auth", credential: dev2.deviceCredential }));
  wsSecondary.send(JSON.stringify({ type: "auth", credential: dev2.deviceCredential }));
  assert.equal((JSON.parse(await pReady) as { type: string }).type, "ready");
  assert.equal((JSON.parse(await sReady) as { type: string }).type, "ready");

  // Commit on secondary vault should wake ONLY secondary WS, not primary
  const sChanged = waitForMessage(wsSecondary);
  let primaryGotMessage = false;
  wsPrimary.addEventListener("message", () => { primaryGotMessage = true; });
  const sealed = await secondaryCrypto.seal({
    operationId: crypto.randomUUID(),
    fileId: crypto.randomUUID(),
    versionId: crypto.randomUUID(),
    kind: "create",
    expectedFileRevision: null,
    expectedNamespaceRevision: 0,
    issuedAtMs: Date.now(),
  }, "work.md", new TextEncoder().encode("hello work"));
  for (const chunk of sealed.chunks) await secondaryApi1.upload(chunk.id, chunk.bytes);
  await secondaryApi1.commit(sealed.request);
  const wakeMsg = JSON.parse(await sChanged) as { type: string; revision: number };
  assert.equal(wakeMsg.type, "changed");
  assert.equal(wakeMsg.revision, 1);

  const primaryChanges = await primaryApi1.changes({ afterRevision: 0 });
  assert.equal(primaryChanges.changes.length, 0);
  assert.equal(primaryGotMessage, false);

  // Test E2EE live cursor presence relay on secondary vault (dev1 -> dev2)
  const wsSecondaryDev1 = new WebSocket(`${wsOrigin}/v1/vaults/${secondaryId}/wake`);
  await new Promise<void>((res, rej) => { wsSecondaryDev1.addEventListener("open", () => res(), { once: true }); wsSecondaryDev1.addEventListener("error", rej, { once: true }); });
  const d1Ready = waitForMessage(wsSecondaryDev1);
  wsSecondaryDev1.send(JSON.stringify({ type: "auth", credential: dev1.deviceCredential }));
  assert.equal((JSON.parse(await d1Ready) as { type: string }).type, "ready");

  const presenceKey = await derivePresenceKey(secondaryKey, secondaryId);
  const hash = quickDocHash("hello work");
  assert.notEqual(hash, quickDocHash("hello"));
  const cipher = await sealPresence(presenceKey, secondaryId, dev1.deviceId, {
    path: "work.md",
    line: 4,
    ch: 12,
    endLine: 4,
    endCh: 18,
    deviceName: "Laptop",
    ts: Date.now(),
    docHash: hash,
  });
  const presenceWait = waitForMessage(wsSecondary, (text) => text.includes("\"presence\""));
  wsSecondaryDev1.send(JSON.stringify({ type: "presence", ciphertext: cipher }));
  const relayed = JSON.parse(await presenceWait) as { type: string; deviceId: string; ciphertext: string };
  assert.equal(relayed.type, "presence");
  assert.equal(relayed.deviceId, dev1.deviceId);
  const opened = await openPresence(presenceKey, secondaryId, relayed.deviceId, relayed.ciphertext);
  assert.ok(opened);
  assert.equal(opened.path, "work.md");
  assert.equal(opened.line, 4);
  assert.equal(opened.ch, 12);
  assert.equal(opened.deviceName, "Laptop");
  assert.equal(opened.docHash, hash);
  // Wrong deviceId AAD must be rejected
  assert.equal(await openPresence(presenceKey, secondaryId, dev2.deviceId, relayed.ciphertext), null);

  // Closing dev1 socket must notify dev2 with presence_gone
  const goneWait = waitForMessage(wsSecondary, (text) => text.includes("\"presence_gone\""));
  wsSecondaryDev1.close(1000);
  const gone = JSON.parse(await goneWait) as { type: string; deviceId: string };
  assert.equal(gone.type, "presence_gone");
  assert.equal(gone.deviceId, dev1.deviceId);

  // Revoking dev2 must close BOTH primary and secondary WebSockets
  const pClose = waitForClose(wsPrimary);
  const sClose = waitForClose(wsSecondary);
  await ownerApi.revokeDevice(dev2.deviceId);
  assert.equal(await pClose, 1008);
  assert.equal(await sClose, 1008);
});
