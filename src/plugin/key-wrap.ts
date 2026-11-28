import { argon2idAsync } from "@noble/hashes/argon2.js";
import { VaultCrypto, base64url, fromBase64url } from "../client/crypto.ts";
import type { Bytes } from "../client/journal.ts";
import type { AuthSetupRequest } from "../protocol/v1.ts";
import { isId, isSecret, isUsername, normalizeUsername } from "../protocol/validation.ts";

const kdf = "argon2id-v19-m65536-t3-p1";
const prefix = "cloudsync-recovery-v1.";
const pairPrefix = "cloudsync-pair-v1.";
const recoveryAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

export interface WrappedSecret {
  format: 1;
  kdf: typeof kdf;
  salt: string;
  nonce: string;
  ciphertext: string;
}

export interface AttachmentFilters {
  images: boolean;
  pdfs: boolean;
  audio: boolean;
  video: boolean;
  maxFileSizeMb: number;
}

export interface ConfigSyncOptions {
  appearance: boolean;
  snippets: boolean;
  hotkeys: boolean;
  coreSettings: boolean;
  pluginSettings?: boolean;
}

export type SyncPace = "auto" | "live" | "eco";

export interface DeviceProfile {
  format: 1;
  vaultId: string;
  primaryVaultId?: string;
  username?: string;
  vaultName?: string;
  deviceId: string;
  deviceName?: string;
  origin: string;
  localScope: string;
  phase: "ready" | "bootstrap-pending";
  recoveryKit: string | null;
  secret: WrappedSecret;
  stayUnlocked?: boolean;
  liveCursors?: boolean;
  autoMerge?: boolean;
  syncPace?: SyncPace;
  ownerSecret?: WrappedSecret | null;
  excludedFolders?: string[];
  filters?: AttachmentFilters;
  configSync?: ConfigSyncOptions;
}

export interface PairingBundle {
  origin: string;
  invitation: string;
  recoveryKit: string;
  vaultId?: string;
  username?: string;
}

export const defaultAttachmentFilters: AttachmentFilters = {
  images: true,
  pdfs: true,
  audio: true,
  video: true,
  maxFileSizeMb: 32,
};

export const defaultConfigSyncOptions: ConfigSyncOptions = {
  appearance: false,
  snippets: false,
  hotkeys: false,
  coreSettings: false,
  pluginSettings: false,
};

type DeviceBinding = Pick<DeviceProfile, "vaultId" | "deviceId" | "origin" | "localScope">;

function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Invalid key material format");
  return value as Record<string, unknown>;
}

function parseWrapped(value: unknown): WrappedSecret {
  const data = object(value);
  const { format, kdf: algorithm, salt, nonce, ciphertext } = data;
  if (format !== 1 || algorithm !== kdf || typeof salt !== "string" || salt.length !== 22 || typeof nonce !== "string" || nonce.length !== 16 ||
      typeof ciphertext !== "string" || ciphertext.length < 22 || ciphertext.length > 2048 || Object.keys(data).length !== 5) {
    throw new Error("Unsupported key wrapping format");
  }
  if (fromBase64url(salt).length !== 16 || fromBase64url(nonce).length !== 12 || fromBase64url(ciphertext).length < 16) {
    throw new Error("Invalid wrapped key material");
  }
  return { format, kdf: algorithm, salt, nonce, ciphertext };
}

export function serviceOrigin(input: string): string {
  const address = new URL(input.trim());
  if (address.protocol !== "https:" || address.username || address.password || address.pathname !== "/" || address.search || address.hash) {
    throw new Error("Enter the HTTPS origin of your CloudSync service");
  }
  return address.origin;
}

function parseFilters(value: unknown): AttachmentFilters | undefined {
  if (value === undefined) return undefined;
  const data = object(value);
  const images = typeof data.images === "boolean" ? data.images : true;
  const pdfs = typeof data.pdfs === "boolean" ? data.pdfs : true;
  const audio = typeof data.audio === "boolean" ? data.audio : true;
  const video = typeof data.video === "boolean" ? data.video : true;
  const maxFileSizeMb = typeof data.maxFileSizeMb === "number" && Number.isFinite(data.maxFileSizeMb) &&
    data.maxFileSizeMb >= 1 && data.maxFileSizeMb <= 32 ? Math.floor(data.maxFileSizeMb) : 32;
  return { images, pdfs, audio, video, maxFileSizeMb };
}

function parseConfigSync(value: unknown): ConfigSyncOptions | undefined {
  if (value === undefined) return undefined;
  const data = object(value);
  return {
    appearance: typeof data.appearance === "boolean" ? data.appearance : false,
    snippets: typeof data.snippets === "boolean" ? data.snippets : false,
    hotkeys: typeof data.hotkeys === "boolean" ? data.hotkeys : false,
    coreSettings: typeof data.coreSettings === "boolean" ? data.coreSettings : false,
    pluginSettings: typeof data.pluginSettings === "boolean" ? data.pluginSettings : false,
  };
}

const allowedProfileKeys = new Set([
  "format", "vaultId", "primaryVaultId", "username", "vaultName", "deviceId", "deviceName", "origin", "localScope",
  "phase", "recoveryKit", "secret", "stayUnlocked", "liveCursors", "autoMerge", "syncPace", "ownerSecret", "excludedFolders", "filters", "configSync",
]);

export function parseProfile(value: unknown): DeviceProfile | null {
  if (value === null || value === undefined) return null;
  const data = object(value);
  if (Object.keys(data).some((key) => !allowedProfileKeys.has(key))) {
    throw new Error("Invalid CloudSync device profile");
  }
  const { format, vaultId, deviceId, origin, localScope, phase, recoveryKit } = data;
  if (format !== 1 || !isId(vaultId) || !isId(deviceId) || typeof localScope !== "string" || localScope.length === 0 ||
    typeof origin !== "string" || serviceOrigin(origin) !== origin ||
    (phase !== "ready" && phase !== "bootstrap-pending") ||
    (phase === "ready" ? recoveryKit !== null : typeof recoveryKit !== "string" || !recoveryKit.startsWith(prefix) || recoveryKit.length > 4096)) {
    throw new Error("Invalid CloudSync device profile");
  }
  const profile: DeviceProfile = {
    format, vaultId, deviceId, origin, localScope, phase,
    recoveryKit: recoveryKit as string | null,
    secret: parseWrapped(data.secret),
  };
  if (data.primaryVaultId !== undefined) {
    if (!isId(data.primaryVaultId)) throw new Error("Invalid primaryVaultId in device profile");
    profile.primaryVaultId = data.primaryVaultId;
  }
  if (data.username !== undefined) {
    if (typeof data.username !== "string" || !isUsername(normalizeUsername(data.username))) {
      throw new Error("Invalid username in device profile");
    }
    profile.username = normalizeUsername(data.username);
  }
  if (typeof data.vaultName === "string" && data.vaultName.length <= 128) profile.vaultName = data.vaultName;
  if (typeof data.deviceName === "string" && data.deviceName.length <= 64) profile.deviceName = data.deviceName;
  if (typeof data.stayUnlocked === "boolean") profile.stayUnlocked = data.stayUnlocked;
  if (typeof data.liveCursors === "boolean") profile.liveCursors = data.liveCursors;
  if (typeof data.autoMerge === "boolean") profile.autoMerge = data.autoMerge;
  if (data.syncPace === "auto" || data.syncPace === "live" || data.syncPace === "eco") profile.syncPace = data.syncPace;
  if (data.ownerSecret !== undefined && data.ownerSecret !== null) profile.ownerSecret = parseWrapped(data.ownerSecret);
  if (Array.isArray(data.excludedFolders) && data.excludedFolders.every((item): item is string => typeof item === "string" && item.length <= 256)) {
    profile.excludedFolders = data.excludedFolders;
  }
  const filters = parseFilters(data.filters);
  if (filters) profile.filters = filters;
  const configSync = parseConfigSync(data.configSync);
  if (configSync) profile.configSync = configSync;
  return profile;
}

export function validatePassphrase(passphrase: string): void {
  const size = encoder.encode(passphrase).byteLength;
  if (size < 1 || size > 1024) throw new Error("Enter a recovery passphrase of up to 1024 bytes");
}

async function wrappingKey(passphrase: string, salt: Bytes): Promise<CryptoKey> {
  validatePassphrase(passphrase);
  const password = encoder.encode(passphrase);
  try {
    const derived = await argon2idAsync(password, salt, { version: 0x13, m: 65_536, t: 3, p: 1, dkLen: 32, asyncTick: 8 });
    try {
      return await crypto.subtle.importKey("raw", derived, "AES-GCM", false, ["encrypt", "decrypt"]);
    } finally { derived.fill(0); }
  } finally { password.fill(0); }
}

function authenticated(binding: readonly string[]): Bytes {
  return encoder.encode(JSON.stringify(["cloudsync", 1, kdf, ...binding]));
}

async function wrapSecret(passphrase: string, bytes: Bytes, binding: readonly string[]): Promise<WrappedSecret> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const key = await wrappingKey(passphrase, salt);
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: authenticated(binding) }, key, bytes);
  return { format: 1, kdf, salt: base64url(salt), nonce: base64url(nonce), ciphertext: base64url(new Uint8Array(ciphertext)) };
}

async function unwrapSecret(passphrase: string, input: WrappedSecret, binding: readonly string[]): Promise<Bytes> {
  const wrapped = parseWrapped(input);
  const key = await wrappingKey(passphrase, fromBase64url(wrapped.salt));
  try {
    return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromBase64url(wrapped.nonce),
      additionalData: authenticated(binding) }, key, fromBase64url(wrapped.ciphertext)));
  } catch {
    throw new Error("The passphrase or wrapped key could not be verified");
  }
}

export async function createRecoveryKit(vaultId: string, key: Bytes, passphrase: string): Promise<string> {
  if (!isId(vaultId) || key.length !== 32) throw new Error("Invalid recovery key");
  const wrapped = await wrapSecret(passphrase, key, ["recovery", vaultId]);
  return prefix + base64url(encoder.encode(JSON.stringify([vaultId, wrapped])));
}

export async function openRecoveryKit(input: string, passphrase: string) {
  const kit = input.trim();
  if (!kit.startsWith(prefix) || kit.length > 4096) throw new Error("Enter a CloudSync v1 recovery kit");
  const data: unknown = JSON.parse(decoder.decode(fromBase64url(kit.slice(prefix.length))));
  if (!Array.isArray(data) || data.length !== 2 || !isId(data[0])) throw new Error("Invalid CloudSync recovery kit");
  const vaultId = data[0];
  const key = await unwrapSecret(passphrase, parseWrapped(data[1]), ["recovery", vaultId]);
  if (key.byteLength !== 32) throw new Error("Invalid vault recovery key size");
  return { vaultId, key };
}

export function createPairingBundle(bundle: PairingBundle): string {
  const origin = serviceOrigin(bundle.origin);
  if (!isSecret(bundle.invitation) || !bundle.recoveryKit.startsWith(prefix)) {
    throw new Error("Invalid pairing bundle parameters");
  }
  const username = bundle.username ? normalizeUsername(bundle.username) : undefined;
  if (username !== undefined && !isUsername(username)) {
    throw new Error("Invalid username in pairing bundle");
  }
  const vaultId = bundle.vaultId && isId(bundle.vaultId) ? bundle.vaultId : null;
  const payload = username !== undefined
    ? [1, origin, bundle.invitation, bundle.recoveryKit, vaultId, username]
    : vaultId !== null
      ? [1, origin, bundle.invitation, bundle.recoveryKit, vaultId]
      : [1, origin, bundle.invitation, bundle.recoveryKit];
  return pairPrefix + base64url(encoder.encode(JSON.stringify(payload)));
}

export function parsePairingBundle(input: string): PairingBundle {
  const trimmed = input.trim();
  if (!trimmed.startsWith(pairPrefix) || trimmed.length > 8192) {
    throw new Error("Enter a valid CloudSync pairing code");
  }
  const data: unknown = JSON.parse(decoder.decode(fromBase64url(trimmed.slice(pairPrefix.length))));
  if (!Array.isArray(data) || (data.length !== 4 && data.length !== 5 && data.length !== 6) || data[0] !== 1) {
    throw new Error("Invalid CloudSync pairing code");
  }
  const origin = serviceOrigin(String(data[1]));
  if (!isSecret(data[2]) || typeof data[3] !== "string" || !data[3].startsWith(prefix)) {
    throw new Error("Invalid CloudSync pairing code");
  }
  const rawVaultId = data.length >= 5 ? data[4] : undefined;
  const vaultId = rawVaultId === null ? undefined : rawVaultId;
  if (vaultId !== undefined && !isId(vaultId)) throw new Error("Invalid vault identity in pairing code");
  const rawUsername = data.length === 6 ? data[5] : undefined;
  let username: string | undefined;
  if (rawUsername !== undefined && rawUsername !== null) {
    if (typeof rawUsername !== "string" || !isUsername(normalizeUsername(rawUsername))) {
      throw new Error("Invalid username in pairing code");
    }
    username = normalizeUsername(rawUsername);
  }
  return {
    origin,
    invitation: data[2],
    recoveryKit: data[3],
    ...(vaultId === undefined ? {} : { vaultId }),
    ...(username === undefined ? {} : { username }),
  };
}

export async function deriveVaultKey(masterKey: Bytes, primaryVaultId: string, targetVaultId: string): Promise<Bytes> {
  if (masterKey.length !== 32 || !isId(primaryVaultId) || !isId(targetVaultId)) {
    throw new Error("Invalid vault key derivation inputs");
  }
  if (targetVaultId === primaryVaultId) return masterKey.slice();
  const root = await crypto.subtle.importKey("raw", masterKey, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({
    name: "HKDF",
    hash: "SHA-256",
    salt: new Uint8Array(),
    info: encoder.encode(JSON.stringify(["cloudsync", 1, "vault-key", targetVaultId])),
  }, root, 256);
  return new Uint8Array(bits);
}

async function vaultNameKey(masterKey: Bytes, vaultId: string): Promise<CryptoKey> {
  const root = await crypto.subtle.importKey("raw", masterKey, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({
    name: "HKDF",
    hash: "SHA-256",
    salt: new Uint8Array(),
    info: encoder.encode(JSON.stringify(["cloudsync", 1, "vault-name", vaultId])),
  }, root, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

export async function encryptVaultName(masterKey: Bytes, vaultId: string, name: string): Promise<string> {
  const trimmed = name.trim();
  if (trimmed.length === 0 || trimmed.length > 128) throw new Error("Invalid vault name");
  const key = await vaultNameKey(masterKey, vaultId);
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const aad = encoder.encode(JSON.stringify(["cloudsync", 1, "vault-name", vaultId]));
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad }, key, encoder.encode(trimmed)));
  const combined = new Uint8Array(12 + ciphertext.byteLength);
  combined.set(nonce);
  combined.set(ciphertext, 12);
  return base64url(combined);
}

export async function decryptVaultName(masterKey: Bytes, vaultId: string, encrypted: string): Promise<string | null> {
  try {
    const raw = fromBase64url(encrypted);
    if (raw.byteLength < 29) return null;
    const key = await vaultNameKey(masterKey, vaultId);
    const aad = encoder.encode(JSON.stringify(["cloudsync", 1, "vault-name", vaultId]));
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: raw.subarray(0, 12), additionalData: aad }, key, raw.subarray(12));
    return decoder.decode(plain);
  } catch {
    return null;
  }
}

export async function wrapOwnerCredential(origin: string, passphrase: string, ownerCredential: string): Promise<WrappedSecret> {
  if (!isSecret(ownerCredential)) throw new Error("Invalid owner credential");
  const bytes = encoder.encode(ownerCredential);
  try {
    return await wrapSecret(passphrase, bytes, ["owner", serviceOrigin(origin)]);
  } finally { bytes.fill(0); }
}

export async function unwrapOwnerCredential(origin: string, passphrase: string, wrapped: WrappedSecret): Promise<string> {
  const bytes = await unwrapSecret(passphrase, wrapped, ["owner", serviceOrigin(origin)]);
  try {
    const credential = decoder.decode(bytes);
    if (!isSecret(credential)) throw new Error("Invalid owner credential");
    return credential;
  } finally { bytes.fill(0); }
}

function deviceBinding(profile: DeviceBinding): readonly string[] {
  return ["device", profile.vaultId, profile.deviceId, profile.origin, profile.localScope];
}

export async function wrapDevice(
  profile: DeviceBinding & Partial<Pick<DeviceProfile, "primaryVaultId" | "username" | "vaultName" | "deviceName" | "stayUnlocked" | "liveCursors" | "autoMerge" | "ownerSecret" | "excludedFolders" | "filters" | "configSync">>,
  passphrase: string,
  key: Bytes,
  credential: string,
  recoveryKit: string | null = null,
): Promise<DeviceProfile> {
  if (key.length !== 32 || !isSecret(credential)) throw new Error("Invalid device key material");
  const bytes = encoder.encode(JSON.stringify([base64url(key), credential]));
  try {
    const binding: DeviceBinding = {
      vaultId: profile.vaultId,
      deviceId: profile.deviceId,
      origin: profile.origin,
      localScope: profile.localScope,
    };
    const result: DeviceProfile = {
      format: 1,
      ...binding,
      phase: recoveryKit === null ? "ready" : "bootstrap-pending",
      recoveryKit,
      secret: await wrapSecret(passphrase, bytes, deviceBinding(binding)),
    };
    if (profile.primaryVaultId !== undefined) result.primaryVaultId = profile.primaryVaultId;
    if (profile.username !== undefined) result.username = normalizeUsername(profile.username);
    if (profile.vaultName !== undefined) result.vaultName = profile.vaultName;
    if (profile.deviceName !== undefined) result.deviceName = profile.deviceName;
    if (profile.stayUnlocked !== undefined) result.stayUnlocked = profile.stayUnlocked;
    if (profile.liveCursors !== undefined) result.liveCursors = profile.liveCursors;
    if (profile.autoMerge !== undefined) result.autoMerge = profile.autoMerge;
    if (profile.ownerSecret !== undefined) result.ownerSecret = profile.ownerSecret;
    if (profile.excludedFolders !== undefined) result.excludedFolders = profile.excludedFolders;
    if (profile.filters !== undefined) result.filters = profile.filters;
    if (profile.configSync !== undefined) result.configSync = profile.configSync;
    return result;
  } finally { bytes.fill(0); }
}

export async function unlockDevice(profile: DeviceProfile, passphrase: string) {
  const bytes = await unwrapSecret(passphrase, profile.secret, deviceBinding(profile));
  try {
    const secrets: unknown = JSON.parse(decoder.decode(bytes));
    if (!Array.isArray(secrets) || secrets.length !== 2 || !isSecret(secrets[0]) || !isSecret(secrets[1])) throw new Error("Invalid device keys");
    return { key: fromBase64url(secrets[0]), credential: secrets[1] };
  } finally { bytes.fill(0); }
}

export async function journalEncryptionKey(profile: DeviceBinding, key: Bytes): Promise<CryptoKey> {
  const root = await crypto.subtle.importKey("raw", key, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(),
    info: authenticated(["journal", ...deviceBinding(profile)]) }, root, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

export function newVaultKey(): Bytes {
  return VaultCrypto.generateKey();
}

export function generateRecoveryCode(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(24));
  let raw = "";
  for (const byte of bytes) {
    raw += recoveryAlphabet[byte & 31]!;
  }
  return raw.match(/.{1,4}/g)!.join("-");
}

export function normalizeRecoveryCode(input: string): string {
  const cleaned = input.trim().toUpperCase().replace(/[\s-]+/g, "");
  if (cleaned.length !== 24) {
    throw new Error("Enter a 24-character recovery code (6 groups of 4 characters)");
  }
  for (const ch of cleaned) {
    if (!recoveryAlphabet.includes(ch)) {
      throw new Error("Recovery code contains an invalid character");
    }
  }
  return cleaned;
}

export async function deriveAccountKeys(secretInput: string, existingSalt?: string): Promise<{
  salt: string;
  authSecret: string;
  wrapKey: CryptoKey;
}> {
  const saltBytes = existingSalt ? fromBase64url(existingSalt) : crypto.getRandomValues(new Uint8Array(16));
  if (saltBytes.byteLength !== 16) throw new Error("Invalid account salt");
  const passwordBytes = encoder.encode(secretInput.normalize("NFC"));
  const derived = await argon2idAsync(passwordBytes, saltBytes, { m: 65_536, t: 3, p: 1, dkLen: 64 });
  try {
    const authSecret = base64url(derived.subarray(0, 32));
    const wrapKey = await crypto.subtle.importKey(
      "raw",
      derived.slice(32, 64),
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
    return { salt: base64url(saltBytes), authSecret, wrapKey };
  } finally {
    passwordBytes.fill(0);
    derived.fill(0);
  }
}

export async function wrapMasterKeyForServer(
  masterKey: Bytes,
  vaultId: string,
  wrapKey: CryptoKey,
  domain: "account" | "recovery",
): Promise<string> {
  if (masterKey.byteLength !== 32 || !isId(vaultId)) throw new Error("Invalid master key inputs");
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const aad = encoder.encode(JSON.stringify(["cloudsync", 1, domain, vaultId]));
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad }, wrapKey, masterKey));
  const combined = new Uint8Array(12 + ciphertext.byteLength);
  combined.set(nonce);
  combined.set(ciphertext, 12);
  return base64url(combined);
}

export async function unwrapMasterKeyFromServer(
  wrappedBase64: string,
  vaultId: string,
  wrapKey: CryptoKey,
  domain: "account" | "recovery",
): Promise<Bytes> {
  if (!isId(vaultId)) throw new Error("Invalid vault identity");
  const raw = fromBase64url(wrappedBase64);
  if (raw.byteLength < 12 + 32 + 16) throw new Error("Invalid wrapped master key");
  const aad = encoder.encode(JSON.stringify(["cloudsync", 1, domain, vaultId]));
  try {
    const plain = new Uint8Array(await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: raw.subarray(0, 12), additionalData: aad },
      wrapKey,
      raw.subarray(12),
    ));
    if (plain.byteLength !== 32) throw new Error("Invalid decrypted master key");
    return plain;
  } catch {
    throw new Error(domain === "recovery" ? "Recovery code could not decrypt the vault key" : "Password could not decrypt the vault key");
  }
}

export async function prepareAccountSetup(
  masterKey: Bytes,
  vaultId: string,
  password: string,
  existingRecoveryCode?: string,
): Promise<{ recoveryCode: string; setup: AuthSetupRequest }> {
  validatePassphrase(password);
  const recoveryCode = existingRecoveryCode ? normalizeRecoveryCode(existingRecoveryCode).match(/.{1,4}/g)!.join("-") : generateRecoveryCode();
  const passwordKeys = await deriveAccountKeys(password);
  const recoveryKeys = await deriveAccountKeys(normalizeRecoveryCode(recoveryCode));
  const wrappedMasterKey = await wrapMasterKeyForServer(masterKey, vaultId, passwordKeys.wrapKey, "account");
  const recoveryWrappedKey = await wrapMasterKeyForServer(masterKey, vaultId, recoveryKeys.wrapKey, "recovery");
  return {
    recoveryCode,
    setup: {
      authSalt: passwordKeys.salt,
      authSecret: passwordKeys.authSecret,
      wrappedMasterKey,
      recoverySalt: recoveryKeys.salt,
      recoveryAuthSecret: recoveryKeys.authSecret,
      recoveryWrappedKey,
    },
  };
}
