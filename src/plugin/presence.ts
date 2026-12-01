import { base64url, fromBase64url } from "../client/crypto.ts";
import type { Bytes } from "../client/journal.ts";

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });
const maxClockSkewMs = 120_000;

const cursorPalette = [
  "#3b82f6", // blue
  "#10b981", // emerald
  "#f59e0b", // amber
  "#ec4899", // pink
  "#8b5cf6", // violet
  "#06b6d4", // cyan
  "#f97316", // orange
  "#ef4444", // red
];

export interface PresencePayload {
  path: string | null;
  line: number;
  ch: number;
  endLine?: number;
  endCh?: number;
  deviceName: string;
  ts: number;
  docHash?: string;
}

export interface RemoteCursor {
  deviceId: string;
  deviceName: string;
  color: string;
  path: string;
  line: number;
  ch: number;
  endLine?: number;
  endCh?: number;
  docHash?: string;
  updatedAt: number;
}

export function quickDocHash(text: string): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x01000193;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    h1 ^= code;
    h1 = Math.imul(h1, 0x01000193);
    h2 ^= code + i;
    h2 = Math.imul(h2, 0x85ebca6b);
  }
  return `${text.length}:${(h1 >>> 0).toString(36)}:${(h2 >>> 0).toString(36)}`;
}

export interface TextChunkIterable {
  readonly length: number;
  iter(): { next(): { done: boolean; value: string } };
}

export function quickDocHashDoc(doc: TextChunkIterable): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x01000193;
  let pos = 0;
  const cursor = doc.iter();
  for (;;) {
    const step = cursor.next();
    if (step.done) break;
    const chunk = step.value;
    for (let i = 0; i < chunk.length; i++, pos++) {
      const code = chunk.charCodeAt(i);
      h1 ^= code;
      h1 = Math.imul(h1, 0x01000193);
      h2 ^= code + pos;
      h2 = Math.imul(h2, 0x85ebca6b);
    }
  }
  return `${doc.length}:${(h1 >>> 0).toString(36)}:${(h2 >>> 0).toString(36)}`;
}

export function colorForDevice(deviceId: string): string {
  let hash = 0;
  for (let i = 0; i < deviceId.length; i++) {
    hash = ((hash << 5) - hash + deviceId.charCodeAt(i)) | 0;
  }
  return cursorPalette[Math.abs(hash) % cursorPalette.length]!;
}

export async function derivePresenceKey(vaultKey: Bytes, vaultId: string): Promise<CryptoKey> {
  const root = await crypto.subtle.importKey("raw", vaultKey, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(),
      info: encoder.encode(JSON.stringify(["cloudsync", 1, "presence", vaultId])),
    },
    root,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

export async function sealPresence(
  key: CryptoKey,
  vaultId: string,
  deviceId: string,
  payload: PresencePayload,
): Promise<string> {
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const aad = encoder.encode(JSON.stringify(["cloudsync", 1, "presence", vaultId, deviceId]));
  const compact = [
    1,
    payload.path,
    payload.line,
    payload.ch,
    payload.endLine ?? payload.line,
    payload.endCh ?? payload.ch,
    payload.deviceName.slice(0, 48),
    payload.ts,
    payload.docHash ?? "",
  ];
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad }, key, encoder.encode(JSON.stringify(compact))),
  );
  const combined = new Uint8Array(12 + ciphertext.byteLength);
  combined.set(nonce);
  combined.set(ciphertext, 12);
  return base64url(combined);
}

export async function openPresence(
  key: CryptoKey,
  vaultId: string,
  deviceId: string,
  ciphertext: string,
  nowMs = Date.now(),
): Promise<PresencePayload | null> {
  try {
    const raw = fromBase64url(ciphertext);
    if (raw.byteLength < 12 + 16) return null;
    const aad = encoder.encode(JSON.stringify(["cloudsync", 1, "presence", vaultId, deviceId]));
    const plain = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: raw.subarray(0, 12), additionalData: aad },
      key,
      raw.subarray(12),
    );
    const data: unknown = JSON.parse(decoder.decode(plain));
    if (!Array.isArray(data) || (data.length !== 8 && data.length !== 9) || data[0] !== 1) return null;
    const [, path, line, ch, endLine, endCh, deviceName, ts, rawDocHash] = data;
    if ((path !== null && typeof path !== "string") ||
        typeof line !== "number" || !Number.isSafeInteger(line) || line < 0 ||
        typeof ch !== "number" || !Number.isSafeInteger(ch) || ch < 0 ||
        typeof endLine !== "number" || !Number.isSafeInteger(endLine) || endLine < 0 ||
        typeof endCh !== "number" || !Number.isSafeInteger(endCh) || endCh < 0 ||
        typeof deviceName !== "string" || typeof ts !== "number" || !Number.isSafeInteger(ts)) {
      return null;
    }
    if (rawDocHash !== undefined && typeof rawDocHash !== "string") return null;
    if (Math.abs(nowMs - ts) > maxClockSkewMs) return null;
    const docHash = typeof rawDocHash === "string" && rawDocHash.length > 0 ? rawDocHash : undefined;
    return { path, line, ch, endLine, endCh, deviceName, ts, ...(docHash ? { docHash } : {}) };
  } catch {
    return null;
  }
}
