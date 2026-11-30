import assert from "node:assert/strict";
import test from "node:test";
import {
  VaultApi, fetchAuthParams, loginWithPassword, redeemDevice,
} from "../src/client/api.ts";
import { VaultCrypto } from "../src/client/crypto.ts";
import { PortablePaths } from "../src/client/paths.ts";
import {
  decryptVaultName, deriveAccountKeys, deriveVaultKey, encryptVaultName, prepareAccountSetup,
  unwrapMasterKeyFromServer,
} from "../src/plugin/key-wrap.ts";
import { generateTotpCode } from "../src/protocol/totp.ts";
import { FakeClock } from "../tests/fixtures/protocol.ts";
import { openService } from "./test-fixture.ts";

test("Cloudflare Worker isolates secondary vaults, encrypted names, and delegated auth", async (t) => {
  const clock = new FakeClock();
  const fixture = await openService({ clock });
  t.after(() => fixture.close());

  const origin = "https://worker.local.test";
  const ownerApi = new VaultApi(origin, fixture.ownerCredential, fixture.fetch);
  const inv1 = await ownerApi.issueInvitation();
  const inv2 = await ownerApi.issueInvitation();
  const dev1 = await redeemDevice(origin, inv1.invitation, fixture.fetch, "PC");
  const dev2 = await redeemDevice(origin, inv2.invitation, fixture.fetch, "Pixel");

  const { devices } = await ownerApi.listDevices();
  assert.equal(devices.length, 2);
  assert.equal(devices.find((d) => d.deviceId === dev1.deviceId)?.deviceName, "PC");
  assert.equal(devices.find((d) => d.deviceId === dev2.deviceId)?.deviceName, "Pixel");

  const paths = new PortablePaths();
  const masterKey = VaultCrypto.generateKey();
  const primaryId = dev1.vaultId;
  const primaryApi1 = new VaultApi(origin, dev1.deviceCredential, fixture.fetch);
  const primaryApi2 = new VaultApi(origin, dev2.deviceCredential, fixture.fetch);
  const primaryCrypto = await VaultCrypto.importKey(primaryId, masterKey, paths);
  const primaryProof = await primaryCrypto.bootstrapProof();
  await primaryApi1.confirmKey(primaryProof, true);
  await primaryApi2.confirmKey(primaryProof, false);

  const encPrimary = await encryptVaultName(masterKey, primaryId, "Main Vault");
  await primaryApi1.updateVaultName(primaryId, encPrimary);

  const secondaryId = crypto.randomUUID();
  const encSecondary = await encryptVaultName(masterKey, secondaryId, "Second Vault");
  const created = await primaryApi1.createVault(encSecondary, secondaryId);
  assert.equal(created.vaultId, secondaryId);

  const { vaults } = await primaryApi2.listVaults();
  assert.equal(vaults.length, 2);
  assert.equal(await decryptVaultName(masterKey, primaryId, vaults[0]!.encryptedName!), "Main Vault");
  assert.equal(await decryptVaultName(masterKey, secondaryId, vaults[1]!.encryptedName!), "Second Vault");

  const secondaryKey = await deriveVaultKey(masterKey, primaryId, secondaryId);
  const secondaryCrypto = await VaultCrypto.importKey(secondaryId, secondaryKey, paths);
  const secondaryApi1 = new VaultApi(origin, dev1.deviceCredential, fixture.fetch, secondaryId);
  const secondaryApi2 = new VaultApi(origin, dev2.deviceCredential, fixture.fetch, secondaryId);
  const secondaryProof = await secondaryCrypto.bootstrapProof();
  await secondaryApi1.confirmKey(secondaryProof, true);
  await secondaryApi2.confirmKey(secondaryProof, false);

  const sealed = await secondaryCrypto.seal({
    operationId: crypto.randomUUID(),
    fileId: crypto.randomUUID(),
    versionId: crypto.randomUUID(),
    kind: "create",
    expectedFileRevision: null,
    expectedNamespaceRevision: 0,
    issuedAtMs: Date.now(),
  }, "note.md", new TextEncoder().encode("cloudflare multi-vault works"));
  for (const chunk of sealed.chunks) await secondaryApi1.upload(chunk.id, chunk.bytes);
  await secondaryApi1.commit(sealed.request);

  const secondaryChanges = await secondaryApi2.changes({ afterRevision: 0 });
  assert.equal(secondaryChanges.changes.length, 1);
  const primaryChanges = await primaryApi2.changes({ afterRevision: 0 });
  assert.equal(primaryChanges.changes.length, 0);

  // Verify revocation blocks secondary vault access too
  await ownerApi.revokeDevice(dev2.deviceId);
  await assert.rejects(() => secondaryApi2.changes({ afterRevision: 0 }));

  // Verify Account Password + TOTP 2FA login on Cloudflare DO
  const { setup } = await prepareAccountSetup(masterKey, primaryId, "cloudflare strong password!");
  await primaryApi1.setupAccount(setup);
  const totp = await primaryApi1.beginTotp();
  const code = (await generateTotpCode(totp.secret, clock.now())).code;
  await primaryApi1.confirmTotp(code);

  const params = await fetchAuthParams(origin, fixture.fetch);
  assert.equal(params.configured, true);
  assert.equal(params.totpRequired, true);
  clock.advance(30_000);
  const loginKeys = await deriveAccountKeys("cloudflare strong password!", params.authSalt);
  const loginCode = (await generateTotpCode(totp.secret, clock.now())).code;
  const loggedIn = await loginWithPassword(origin, {
    authSecret: loginKeys.authSecret,
    totpCode: loginCode,
    deviceName: "Cloudflare Phone",
  }, fixture.fetch);
  const unwrapped = await unwrapMasterKeyFromServer(loggedIn.wrappedMasterKey, primaryId, loginKeys.wrapKey, "account");
  assert.deepEqual(unwrapped, masterKey);
});
