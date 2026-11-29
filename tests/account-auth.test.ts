import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  ApiError, VaultApi, fetchAuthParams, fetchRecoveryKey, listAccountDevices, loginWithPassword,
  recoverAccountPassword, revokeAccountDevice,
} from "../src/client/api.ts";
import { VaultCrypto } from "../src/client/crypto.ts";
import { PortablePaths } from "../src/client/paths.ts";
import {
  deriveAccountKeys, normalizeRecoveryCode, prepareAccountSetup, unwrapMasterKeyFromServer,
  wrapMasterKeyForServer,
} from "../src/plugin/key-wrap.ts";
import { base32Encode, generateTotpCode, verifyTotpCode } from "../src/protocol/totp.ts";
import { createHttpServer, listen } from "../src/server/node/http.ts";
import { openStores, provisionOwner } from "../src/server/node/runtime.ts";
import { NodeVaultManager } from "../src/server/node/vault-manager.ts";

test("RFC 6238 TOTP matches official SHA-1 test vectors and rejects replayed steps", async () => {
  // RFC 6238 Appendix B test secret: ASCII "12345678901234567890"
  const secret = base32Encode(new TextEncoder().encode("12345678901234567890"));
  // t = 59s -> RFC 6238 8-digit = 94287082, 6-digit = 287082
  const t59 = await generateTotpCode(secret, 59_000);
  assert.equal(t59.code, "287082");
  // t = 1111111109s -> 8-digit = 07081804, 6-digit = 081804
  const t111 = await generateTotpCode(secret, 1_111_111_109_000);
  assert.equal(t111.code, "081804");

  const ok = await verifyTotpCode(secret, "081804", 1_111_111_109_000, 0);
  assert.equal(ok.valid, true);
  if (!ok.valid) throw new Error("unreachable");
  // Replaying the exact same step must fail
  const replay = await verifyTotpCode(secret, "081804", 1_111_111_109_000, ok.step);
  assert.equal(replay.valid, false);
});

test("Account Password + TOTP 2FA login, device management, and Emergency Recovery Code reset work end-to-end", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "cloudsync-auth-"));
  let currentNow = 1_750_000_000_000;
  const { ownerCredential, vaultId } = await provisionOwner(directory);
  const stores = await openStores(directory);
  const manager = new NodeVaultManager({
    directory,
    primaryVault: stores.vault,
    primaryBlobs: stores.blobs,
    now: () => currentNow,
  });
  const server = createHttpServer(manager, undefined, undefined, false, manager);
  const port = await listen(server, "127.0.0.1", 0);
  const origin = "https://auth.local.test";
  const httpOrigin = `http://127.0.0.1:${port}`;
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

  // 1. Before setup: /v1/auth/params shows configured: false
  const initialParams = await fetchAuthParams(origin, transport);
  assert.equal(initialParams.configured, false);
  assert.equal(initialParams.vaultId, vaultId);
  assert.equal(initialParams.totpRequired, false);

  // 2. Owner sets up Account Password + Short Emergency Recovery Code
  const ownerApi = new VaultApi(origin, ownerCredential, transport);
  const masterKey = VaultCrypto.generateKey();
  const { recoveryCode, setup } = await prepareAccountSetup(masterKey, vaultId, "first strong password!");
  assert.match(recoveryCode, /^[A-Z2-9]{4}(-[A-Z2-9]{4}){5}$/);
  await ownerApi.setupAccount(setup);

  const afterSetup = await fetchAuthParams(origin, transport);
  assert.equal(afterSetup.configured, true);
  assert.equal(afterSetup.totpRequired, false);
  assert.ok(afterSetup.authSalt);
  assert.ok(afterSetup.recoverySalt);

  // 3. New device logs in with JUST password (no invitation, no recovery kit!)
  const dev1Keys = await deriveAccountKeys("first strong password!", afterSetup.authSalt);
  const dev1Login = await loginWithPassword(origin, {
    authSecret: dev1Keys.authSecret,
    deviceName: "Work Laptop",
  }, transport);
  const unwrapped1 = await unwrapMasterKeyFromServer(dev1Login.wrappedMasterKey, vaultId, dev1Keys.wrapKey, "account");
  assert.deepEqual(unwrapped1, masterKey);

  // Confirm device key so it can manage 2FA / change password
  const paths = new PortablePaths();
  const dev1Crypto = await VaultCrypto.importKey(vaultId, unwrapped1, paths);
  const dev1Api = new VaultApi(origin, dev1Login.deviceCredential, transport);
  await dev1Api.confirmKey(await dev1Crypto.bootstrapProof(), true);

  // 4. Enable TOTP 2FA from the unlocked device
  const totp = await dev1Api.beginTotp();
  assert.ok(totp.uri.startsWith("otpauth://totp/"));
  const confirmCode = (await generateTotpCode(totp.secret, currentNow)).code;
  await dev1Api.confirmTotp(confirmCode);

  const totpParams = await fetchAuthParams(origin, transport);
  assert.equal(totpParams.totpRequired, true);

  // 5. Next login without 2FA must fail with totp_required
  await assert.rejects(
    () => loginWithPassword(origin, { authSecret: dev1Keys.authSecret, deviceName: "Phone" }, transport),
    (err: unknown) => err instanceof ApiError && err.code === "totp_required",
  );

  // Advance clock by 30s for a fresh TOTP step, login succeeds!
  currentNow += 30_000;
  const loginCode = (await generateTotpCode(totp.secret, currentNow)).code;
  const dev2Login = await loginWithPassword(origin, {
    authSecret: dev1Keys.authSecret,
    totpCode: loginCode,
    deviceName: "Pixel 8 Pro",
  }, transport);
  const unwrapped2 = await unwrapMasterKeyFromServer(dev2Login.wrappedMasterKey, vaultId, dev1Keys.wrapKey, "account");
  assert.deepEqual(unwrapped2, masterKey);

  // 6. List and revoke devices using account password + 2FA (no owner credential!)
  currentNow += 30_000;
  const listCode = (await generateTotpCode(totp.secret, currentNow)).code;
  const { devices } = await listAccountDevices(origin, { authSecret: dev1Keys.authSecret, totpCode: listCode }, transport);
  assert.equal(devices.length, 2);
  assert.equal(devices.find((d) => d.deviceId === dev2Login.deviceId)?.deviceName, "Pixel 8 Pro");

  currentNow += 30_000;
  const revokeCode = (await generateTotpCode(totp.secret, currentNow)).code;
  await revokeAccountDevice(origin, dev2Login.deviceId, { authSecret: dev1Keys.authSecret, totpCode: revokeCode }, transport);
  const dev2Api = new VaultApi(origin, dev2Login.deviceCredential, transport);
  await assert.rejects(() => dev2Api.limits());

  // 7. Emergency Recovery Code + 2FA resets password and keeps the exact same masterKey!
  currentNow += 30_000;
  const recKeys = await deriveAccountKeys(normalizeRecoveryCode(recoveryCode), totpParams.recoverySalt);
  const recStep1Code = (await generateTotpCode(totp.secret, currentNow)).code;
  const bundle = await fetchRecoveryKey(origin, { recoveryAuthSecret: recKeys.authSecret, totpCode: recStep1Code }, transport);
  const recoveredMasterKey = await unwrapMasterKeyFromServer(bundle.recoveryWrappedKey, vaultId, recKeys.wrapKey, "recovery");
  assert.deepEqual(recoveredMasterKey, masterKey);

  const newPassKeys = await deriveAccountKeys("brand new recovered password!");
  const newWrapped = await wrapMasterKeyForServer(recoveredMasterKey, vaultId, newPassKeys.wrapKey, "account");
  currentNow += 30_000;
  const recStep2Code = (await generateTotpCode(totp.secret, currentNow)).code;
  const dev3 = await recoverAccountPassword(origin, {
    recoveryAuthSecret: recKeys.authSecret,
    totpCode: recStep2Code,
    authSalt: newPassKeys.salt,
    authSecret: newPassKeys.authSecret,
    wrappedMasterKey: newWrapped,
    deviceName: "Recovered Mac",
  }, transport);
  assert.equal(dev3.vaultId, vaultId);

  // Old password must now fail; new password + 2FA must succeed
  currentNow += 30_000;
  const finalCode = (await generateTotpCode(totp.secret, currentNow)).code;
  await assert.rejects(
    () => loginWithPassword(origin, { authSecret: dev1Keys.authSecret, totpCode: finalCode }, transport),
    (err: unknown) => err instanceof ApiError && err.code === "unauthenticated",
  );
  const dev4 = await loginWithPassword(origin, { authSecret: newPassKeys.authSecret, totpCode: finalCode, deviceName: "iPad" }, transport);
  const unwrapped4 = await unwrapMasterKeyFromServer(dev4.wrappedMasterKey, vaultId, newPassKeys.wrapKey, "account");
  assert.deepEqual(unwrapped4, masterKey);
});
