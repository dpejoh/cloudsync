// Zero-dependency RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30-second window) using Web Crypto

const base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const stepSeconds = 30;
const codeDigits = 6;
const windowSteps = 1;

export function base32Encode(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let output = "";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      output += base32Alphabet[(value >>> bits) & 31]!;
    }
  }
  if (bits > 0) {
    output += base32Alphabet[(value << (5 - bits)) & 31]!;
  }
  return output;
}

export function base32Decode(input: string): Uint8Array<ArrayBuffer> {
  const cleaned = input.trim().toUpperCase().replace(/[\s=-]+/g, "");
  if (cleaned.length === 0) throw new Error("Invalid Base32 secret");
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (const char of cleaned) {
    const index = base32Alphabet.indexOf(char);
    if (index === -1) throw new Error("Invalid Base32 character");
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((value >>> bits) & 0xff);
    }
  }
  return new Uint8Array(bytes);
}

export function generateTotpSecret(): string {
  return base32Encode(crypto.getRandomValues(new Uint8Array(20)));
}

export function formatOtpAuthUri(secret: string, label = "Vault", issuer = "CloudSync"): string {
  const cleanLabel = encodeURIComponent(`${issuer}:${label}`);
  const cleanIssuer = encodeURIComponent(issuer);
  return `otpauth://totp/${cleanLabel}?secret=${encodeURIComponent(secret)}&issuer=${cleanIssuer}&algorithm=SHA1&digits=${codeDigits}&period=${stepSeconds}`;
}

export async function generateTotpCode(secret: string, nowMs = Date.now(), stepOffset = 0): Promise<{ code: string; step: number }> {
  const step = Math.floor(nowMs / 1000 / stepSeconds) + stepOffset;
  if (step < 0) throw new Error("Invalid TOTP timestamp");
  const secretBytes = base32Decode(secret);
  const counter = new Uint8Array(8);
  const view = new DataView(counter.buffer);
  view.setUint32(0, Math.floor(step / 0x100000000), false);
  view.setUint32(4, step >>> 0, false);

  const key = await crypto.subtle.importKey("raw", secretBytes, { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const hmac = new Uint8Array(await crypto.subtle.sign("HMAC", key, counter));
  const offset = hmac[hmac.length - 1]! & 0x0f;
  const binary =
    ((hmac[offset]! & 0x7f) << 24) |
    ((hmac[offset + 1]! & 0xff) << 16) |
    ((hmac[offset + 2]! & 0xff) << 8) |
    (hmac[offset + 3]! & 0xff);
  const otp = binary % (10 ** codeDigits);
  return { code: String(otp).padStart(codeDigits, "0"), step };
}

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export async function verifyTotpCode(
  secret: string,
  rawCode: string,
  nowMs = Date.now(),
  lastUsedStep = 0,
): Promise<{ valid: true; step: number } | { valid: false }> {
  const code = rawCode.trim().replace(/\s+/g, "");
  if (!/^\d{6}$/.test(code)) return { valid: false };
  for (let offset = -windowSteps; offset <= windowSteps; offset++) {
    const candidate = await generateTotpCode(secret, nowMs, offset);
    if (constantTimeEqual(candidate.code, code)) {
      if (candidate.step <= lastUsedStep) return { valid: false };
      return { valid: true, step: candidate.step };
    }
  }
  return { valid: false };
}
