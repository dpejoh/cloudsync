export function base64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

export function newSecret(): string {
  return base64url(crypto.getRandomValues(new Uint8Array(32)));
}

export async function digest(value: string | Uint8Array<ArrayBuffer>): Promise<string> {
  const bytes = typeof value === "string" ? new TextEncoder().encode(value) : value;
  return base64url(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
}

const adminPbkdf2Iterations = 100_000;

export async function hashAdminPassword(password: string, existingSalt?: string): Promise<{ salt: string; hash: string }> {
  const saltBytes = existingSalt
    ? Uint8Array.from(atob(existingSalt.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0))
    : crypto.getRandomValues(new Uint8Array(16));
  const salt = existingSalt ?? base64url(saltBytes);
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: saltBytes, iterations: adminPbkdf2Iterations },
    key,
    256,
  );
  return { salt, hash: base64url(new Uint8Array(bits)) };
}

export async function verifyAdminPassword(password: string, salt: string, expectedHash: string): Promise<boolean> {
  const { hash } = await hashAdminPassword(password, salt);
  const a = new TextEncoder().encode(hash);
  const b = new TextEncoder().encode(expectedHash);
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}
