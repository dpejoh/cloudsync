import { base64url, fromBase64url } from "../client/crypto.ts";
import type { Bytes } from "../client/journal.ts";
import { isSecret } from "../protocol/validation.ts";

interface ElectronSafeStorage {
  isEncryptionAvailable(): boolean;
  encryptString(plainText: string): Uint8Array;
  decryptString(encrypted: Uint8Array): string;
}

const sessionDbName = "cloudsync-session-v1";
const sessionStoreName = "sessions";
const keychainPrefix = "cloudsync-keychain-v1:";

function getSafeStorage(): ElectronSafeStorage | null {
  try {
    const req = (globalThis as unknown as { require?: (id: string) => unknown }).require;
    if (typeof req !== "function") return null;
    for (const moduleName of ["electron", "@electron/remote"]) {
      try {
        const mod = req(moduleName) as { safeStorage?: ElectronSafeStorage; remote?: { safeStorage?: ElectronSafeStorage } } | undefined;
        const candidate = mod?.safeStorage ?? mod?.remote?.safeStorage;
        if (candidate && typeof candidate.isEncryptionAvailable === "function" && candidate.isEncryptionAvailable()) {
          return candidate;
        }
      } catch {
        // Try next module
      }
    }
  } catch {
    // Not in Electron
  }
  return null;
}

export function hasOsKeychain(): boolean {
  return getSafeStorage() !== null;
}

function openSessionDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === "undefined") {
      reject(new Error("IndexedDB is unavailable"));
      return;
    }
    const request = indexedDB.open(sessionDbName, 1);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(sessionStoreName)) {
        db.createObjectStore(sessionStoreName);
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error ?? new Error("Could not open session database"));
  });
}

async function idbPut(key: string, value: string): Promise<void> {
  const db = await openSessionDb();
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(sessionStoreName, "readwrite");
      tx.objectStore(sessionStoreName).put(value, key);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error("Could not store session"));
    });
  } finally {
    db.close();
  }
}

async function idbGet(key: string): Promise<string | null> {
  const db = await openSessionDb();
  try {
    return await new Promise<string | null>((resolve, reject) => {
      const tx = db.transaction(sessionStoreName, "readonly");
      const req = tx.objectStore(sessionStoreName).get(key);
      req.onsuccess = () => resolve(typeof req.result === "string" ? req.result : null);
      req.onerror = () => reject(req.error ?? new Error("Could not read session"));
    });
  } finally {
    db.close();
  }
}

async function idbDelete(key: string): Promise<void> {
  const db = await openSessionDb();
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(sessionStoreName, "readwrite");
      tx.objectStore(sessionStoreName).delete(key);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error("Could not delete session"));
    });
  } finally {
    db.close();
  }
}

export interface StoredSessionSecrets {
  key: Bytes;
  credential: string;
}

function serializeSecrets(key: Bytes, credential: string): string {
  return JSON.stringify([base64url(key), credential]);
}

function parseSecrets(raw: string): StoredSessionSecrets | null {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed) || parsed.length !== 2 || typeof parsed[0] !== "string" || !isSecret(parsed[1])) {
      return null;
    }
    const key = fromBase64url(parsed[0]);
    if (key.byteLength !== 32) return null;
    return { key, credential: parsed[1] };
  } catch {
    return null;
  }
}

export async function saveUnlockedSession(deviceId: string, key: Bytes, credential: string): Promise<"keychain" | "local-db"> {
  const payload = serializeSecrets(key, credential);
  const safeStorage = getSafeStorage();
  if (safeStorage && typeof localStorage !== "undefined") {
    const encrypted = safeStorage.encryptString(payload);
    localStorage.setItem(keychainPrefix + deviceId, base64url(new Uint8Array(encrypted)));
    await idbDelete(deviceId).catch(() => {});
    return "keychain";
  }
  await idbPut(deviceId, payload);
  return "local-db";
}

export async function loadUnlockedSession(deviceId: string): Promise<StoredSessionSecrets | null> {
  const safeStorage = getSafeStorage();
  if (safeStorage && typeof localStorage !== "undefined") {
    const stored = localStorage.getItem(keychainPrefix + deviceId);
    if (stored) {
      try {
        const encrypted = fromBase64url(stored);
        const BufferCtor = (globalThis as unknown as { Buffer?: { from(bytes: Uint8Array): Uint8Array } }).Buffer;
        const input = BufferCtor ? BufferCtor.from(encrypted) : encrypted;
        const plain = safeStorage.decryptString(input);
        return parseSecrets(plain);
      } catch {
        localStorage.removeItem(keychainPrefix + deviceId);
      }
    }
  }
  try {
    const stored = await idbGet(deviceId);
    return stored ? parseSecrets(stored) : null;
  } catch {
    return null;
  }
}

export async function clearUnlockedSession(deviceId: string): Promise<void> {
  if (typeof localStorage !== "undefined") {
    localStorage.removeItem(keychainPrefix + deviceId);
  }
  await idbDelete(deviceId).catch(() => {});
}
