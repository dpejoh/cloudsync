import { protocolDefaults } from "../protocol/v1.ts";
import type { CommitRequest, VaultLimits, VersionDescriptor } from "../protocol/v1.ts";
import { isId, parseCommitRequest } from "../protocol/validation.ts";
import { foldPath } from "./paths.ts";
import type { PortablePaths } from "./paths.ts";

const text = new TextEncoder();
const utf8 = new TextDecoder("utf-8", { fatal: true });
const empty = new Uint8Array();
const saltBytes = 32;
const zeroNonce = new Uint8Array(12);
const minCompressBytes = 256;
const incompressibleExtensions = new Set([
  "png", "jpg", "jpeg", "webp", "avif", "gif", "heic", "heif",
  "mp3", "m4a", "ogg", "opus", "aac", "flac",
  "mp4", "mov", "webm", "mkv", "avi",
  "zip", "gz", "tgz", "br", "zst", "7z", "rar", "xz", "bz2",
  "pdf", "woff", "woff2", "epub",
]);

function fileExtension(path: string): string {
  const slash = path.lastIndexOf("/");
  const name = slash === -1 ? path : path.slice(slash + 1);
  const dot = name.lastIndexOf(".");
  return dot > 0 ? name.slice(dot + 1).toLowerCase() : "";
}

async function runStreamTransform(
  bytes: Uint8Array<ArrayBuffer>,
  transform: { readable: ReadableStream<Uint8Array>; writable: WritableStream<BufferSource> },
  maxOutputBytes: number,
): Promise<Uint8Array<ArrayBuffer>> {
  const writer = transform.writable.getWriter();
  const writePromise = writer.write(bytes).then(() => writer.close());
  writePromise.catch(() => {});
  const reader = transform.readable.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const next = await reader.read();
      if (next.done) break;
      total += next.value.byteLength;
      if (total > maxOutputBytes) {
        await reader.cancel().catch(() => {});
        throw new IntegrityError("Decompressed payload exceeded its authenticated limit");
      }
      chunks.push(next.value);
    }
    await writePromise;
  } finally {
    reader.releaseLock();
  }
  const output = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    output.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return output;
}

async function maybeCompress(path: string, bytes: Uint8Array<ArrayBuffer>): Promise<{ bytes: Uint8Array<ArrayBuffer>; compressed: boolean }> {
  if (bytes.byteLength < minCompressBytes || typeof CompressionStream !== "function") {
    return { bytes, compressed: false };
  }
  if (incompressibleExtensions.has(fileExtension(path))) {
    return { bytes, compressed: false };
  }
  try {
    const compressed = await runStreamTransform(bytes, new CompressionStream("deflate-raw"), bytes.byteLength);
    if (compressed.byteLength > 0 && compressed.byteLength <= bytes.byteLength - 64 &&
        compressed.byteLength <= Math.floor(bytes.byteLength * 0.9)) {
      return { bytes: compressed, compressed: true };
    }
  } catch {
    // Fall back to raw bytes if CompressionStream fails or does not shrink the payload
  }
  return { bytes, compressed: false };
}

async function decompressDeflateRaw(bytes: Uint8Array<ArrayBuffer>, expectedBytes: number): Promise<Uint8Array<ArrayBuffer>> {
  if (typeof DecompressionStream !== "function") {
    throw new IntegrityError("This runtime does not support deflate-raw decompression");
  }
  const output = await runStreamTransform(bytes, new DecompressionStream("deflate-raw"), expectedBytes);
  if (output.byteLength !== expectedBytes) {
    throw new IntegrityError("Decompressed payload length does not match descriptor");
  }
  return output;
}

export class IntegrityError extends Error {
  constructor(message: string, cause?: unknown) {
    super(message, { cause });
    this.name = "IntegrityError";
  }
}

export function base64url(bytes: Uint8Array): string {
  let binary = "";
  for (let offset = 0; offset < bytes.length; offset += 8192) binary += String.fromCharCode(...bytes.subarray(offset, offset + 8192));
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

export function fromBase64url(value: string): Uint8Array<ArrayBuffer> {
  if (/[^A-Za-z0-9_-]/.test(value) || value.length % 4 === 1) throw new IntegrityError("Invalid encoded bytes");
  const binary = atob(value.replaceAll("-", "+").replaceAll("_", "/"));
  const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
  if (base64url(bytes) !== value) throw new IntegrityError("Noncanonical encoded bytes");
  return bytes;
}

export async function contentDigest(bytes: Uint8Array<ArrayBuffer>): Promise<string> {
  return base64url(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
}

function encode(value: readonly unknown[]): Uint8Array<ArrayBuffer> {
  return text.encode(JSON.stringify(value));
}

function pack(first: Uint8Array, second: Uint8Array): Uint8Array<ArrayBuffer> {
  const buffer = new Uint8Array(first.length + second.length);
  buffer.set(first);
  buffer.set(second, first.length);
  return buffer;
}

function nonce(index: number): Uint8Array<ArrayBuffer> {
  const bytes = zeroNonce.slice();
  new DataView(bytes.buffer).setUint32(8, index + 1, false);
  return bytes;
}

function aad(additionalData: Uint8Array<ArrayBuffer>, iv = zeroNonce): AesGcmParams {
  return { name: "AES-GCM", iv, additionalData, tagLength: 128 };
}

export async function mapConcurrent<T, R>(
  items: readonly T[],
  concurrency: number,
  worker: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  if (items.length === 0) return [];
  const results = new Array<R>(items.length);
  let nextIndex = 0;
  const count = Math.min(Math.max(1, concurrency), items.length);
  await Promise.all(Array.from({ length: count }, async () => {
    for (;;) {
      const current = nextIndex++;
      if (current >= items.length) return;
      results[current] = await worker(items[current]!, current);
    }
  }));
  return results;
}

type ContentLimits = Pick<VaultLimits, "maxPlaintextFileBytes" | "maxCiphertextChunkBytes">;
type OmitEnvelope<T> = T extends CommitRequest ? Omit<T, "encryptedDescriptor" | "blobs" | "pathTag"> : never;
export type OperationInput = OmitEnvelope<CommitRequest>;
export type SealedOperation = { request: CommitRequest; chunks: { id: string; bytes: Uint8Array<ArrayBuffer> }[] };

export interface AuthenticatedVersion {
  path: string;
  plaintextBytes: number;
  download(read: (id: string) => Promise<Uint8Array<ArrayBuffer>>): Promise<Uint8Array<ArrayBuffer> | null>;
}

type Identity = Pick<CommitRequest, "fileId" | "versionId">;

export class VaultCrypto {
  readonly #vault: string;
  readonly #root: CryptoKey;
  readonly #paths: PortablePaths;
  #tagKey: Promise<CryptoKey> | undefined;

  private constructor(vaultId: string, root: CryptoKey, paths: PortablePaths) {
    this.#vault = vaultId;
    this.#root = root;
    this.#paths = paths;
  }

  static generateKey(): Uint8Array<ArrayBuffer> {
    return crypto.getRandomValues(new Uint8Array(32));
  }

  static async importKey(vaultId: string, key: Uint8Array<ArrayBuffer>, paths: PortablePaths): Promise<VaultCrypto> {
    if (!isId(vaultId) || key.length !== 32) throw new IntegrityError("Invalid vault identity or key");
    return new VaultCrypto(vaultId, await crypto.subtle.importKey("raw", key, "HKDF", false, ["deriveKey"]), paths);
  }

  #domain(domain: string, identity: Identity, suffix: readonly unknown[] = []): Uint8Array<ArrayBuffer> {
    return encode(["cloudsync", 1, domain, this.#vault, identity.fileId, identity.versionId, ...suffix]);
  }

  #key(domain: string, identity: Identity, salt: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
    return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt, info: this.#domain(domain, identity) },
      this.#root, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  }

  #binding(request: CommitRequest | VersionDescriptor): Uint8Array<ArrayBuffer> {
    const expectedNamespace = "expectedNamespaceRevision" in request ? request.expectedNamespaceRevision ?? null : null;
    const restored = "restoredFromRevision" in request ? request.restoredFromRevision ?? null : null;
    return this.#domain("descriptor", request, [request.operationId, request.kind, request.issuedAtMs,
      request.expectedFileRevision, expectedNamespace, restored, request.pathTag,
      request.blobs.map(({ id, ciphertextBytes }) => [id, ciphertextBytes])]);
  }

  async pathTag(path: string): Promise<string> {
    this.#tagKey ??= crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: empty,
      info: encode(["cloudsync", 1, "path-tag", this.#vault]) }, this.#root,
      { name: "HMAC", hash: "SHA-256", length: 256 }, false, ["sign"]);
    return base64url(new Uint8Array(await crypto.subtle.sign("HMAC", await this.#tagKey, text.encode(foldPath(path)))));
  }

  async bootstrapProof(): Promise<string> {
    const info = encode(["cloudsync", 1, "bootstrap-proof", this.#vault]);
    const key = await crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: empty, info }, this.#root,
      { name: "HMAC", hash: "SHA-256", length: 256 }, false, ["sign"]);
    return base64url(new Uint8Array(await crypto.subtle.sign("HMAC", key, info)));
  }

  async seal(input: OperationInput, path: string, bytes: Uint8Array<ArrayBuffer> | null,
    limits: ContentLimits = protocolDefaults): Promise<SealedOperation> {
    const portable = this.#paths.inspect(path);
    if (portable.kind !== "included" || (input.kind === "delete") !== (bytes === null)) throw new IntegrityError("Invalid operation path or content");
    const size = bytes?.byteLength ?? 0;
    if (size > limits.maxPlaintextFileBytes) throw new RangeError("Attachment limit exceeded");
    const sliceSize = limits.maxCiphertextChunkBytes - protocolDefaults.authenticationTagBytes;
    if (!Number.isSafeInteger(sliceSize) || sliceSize < 1) throw new IntegrityError("Invalid ciphertext chunk limit");

    const salt = crypto.getRandomValues(new Uint8Array(saltBytes));
    const [descriptorKey, pathKey] = await Promise.all([this.#key("descriptor", input, salt), this.#key("path", input, salt)]);
    let chunks: SealedOperation["chunks"] = [];
    let compressed = false;
    let storedBytes = size;
    if (bytes && bytes.byteLength !== 0) {
      const prepared = await maybeCompress(portable.path, bytes);
      const payload = prepared.bytes;
      compressed = prepared.compressed;
      storedBytes = payload.byteLength;
      const dataKey = await this.#key("version-data", input, salt);
      const slices: { index: number; plaintext: Uint8Array<ArrayBuffer> }[] = [];
      for (let offset = 0, index = 0; offset < storedBytes; offset += sliceSize, index++) {
        slices.push({ index, plaintext: payload.subarray(offset, Math.min(offset + sliceSize, storedBytes)) });
      }
      chunks = await mapConcurrent(slices, 4, async ({ index, plaintext }) => {
        const binding = this.#domain("chunk", input, [index, plaintext.byteLength]);
        const ciphertext = await crypto.subtle.encrypt(aad(binding, nonce(index)), dataKey, plaintext);
        return { id: crypto.randomUUID(), bytes: new Uint8Array(ciphertext) };
      });
    }
    const pathCipher = await crypto.subtle.encrypt(aad(this.#domain("path", input)), pathKey, text.encode(portable.path));
    const descriptorFields = compressed
      ? [1, base64url(new Uint8Array(pathCipher)), size, "deflate-raw", storedBytes]
      : [1, base64url(new Uint8Array(pathCipher)), size];
    const plaintext = encode(descriptorFields);
    const sealed = parseCommitRequest({ ...input, pathTag: bytes === null ? null : await this.pathTag(portable.path),
      blobs: chunks.map(({ id, bytes: chunk }) => ({ id, ciphertextBytes: chunk.byteLength })), encryptedDescriptor: "AA" });
    const descriptor = await crypto.subtle.encrypt(aad(this.#binding(sealed)), descriptorKey, plaintext);
    return { request: { ...sealed, encryptedDescriptor: base64url(pack(salt, new Uint8Array(descriptor))) }, chunks };
  }

  async authenticate(version: VersionDescriptor): Promise<AuthenticatedVersion> {
    try {
      const bytes = fromBase64url(version.encryptedDescriptor);
      if (bytes.byteLength < saltBytes + protocolDefaults.authenticationTagBytes) throw new IntegrityError("Incomplete descriptor");
      const salt = bytes.subarray(0, saltBytes);
      const [descriptorKey, pathKey] = await Promise.all([
        this.#key("descriptor", version, salt),
        this.#key("path", version, salt),
      ]);
      const raw = await crypto.subtle.decrypt(aad(this.#binding(version)), descriptorKey, bytes.subarray(saltBytes));
      const values: unknown = JSON.parse(utf8.decode(raw));
      if (!Array.isArray(values) || (values.length !== 3 && values.length !== 5) || values[0] !== 1 ||
          typeof values[1] !== "string" || typeof values[2] !== "number" || !Number.isSafeInteger(values[2]) || values[2] < 0) {
        throw new IntegrityError("Malformed descriptor");
      }
      let encoding: "raw" | "deflate-raw" = "raw";
      let expectedChunkBytes = values[2];
      if (values.length === 5) {
        if (values[3] !== "deflate-raw" || typeof values[4] !== "number" || !Number.isSafeInteger(values[4]) ||
            values[4] <= 0 || values[4] > values[2]) {
          throw new IntegrityError("Malformed compressed descriptor");
        }
        encoding = "deflate-raw";
        expectedChunkBytes = values[4];
      }
      const rawPath = await crypto.subtle.decrypt(aad(this.#domain("path", version)), pathKey,
        fromBase64url(values[1]));
      const path = utf8.decode(rawPath);
      const portable = this.#paths.inspect(path);
      if (portable.kind !== "included" || portable.path !== path || (version.pathTag !== null && await this.pathTag(path) !== version.pathTag)) {
        throw new IntegrityError("Authenticated path does not match its tag or scope");
      }
      const plaintextBytes = values[2];
      if (plaintextBytes > protocolDefaults.maxPlaintextFileBytes) throw new IntegrityError("Authenticated length exceeds limit");
      const total = version.blobs.reduce((sum, { ciphertextBytes }) => sum + ciphertextBytes - protocolDefaults.authenticationTagBytes, 0);
      if (total !== expectedChunkBytes || total > protocolDefaults.maxPlaintextFileBytes) throw new IntegrityError("Authenticated length does not match chunks");
      return { path, plaintextBytes, download: (read) => this.#readContent(version, salt, plaintextBytes, expectedChunkBytes, encoding, read) };
    } catch (cause) {
      if (cause instanceof IntegrityError) throw cause;
      throw new IntegrityError("Descriptor authentication failed", cause);
    }
  }

  async #readContent(version: VersionDescriptor, salt: Uint8Array<ArrayBuffer>, plaintextLength: number, storedLength: number,
    encoding: "raw" | "deflate-raw", read: (id: string) => Promise<Uint8Array<ArrayBuffer>>): Promise<Uint8Array<ArrayBuffer> | null> {
    if (version.kind === "delete") return null;
    const result = new Uint8Array(storedLength);
    if (version.blobs.length === 0) return result;
    const key = await this.#key("version-data", version, salt);
    const plainChunks = await mapConcurrent(version.blobs, 4, async (reference, index) => {
      const ciphertext = await read(reference.id);
      if (ciphertext.byteLength !== reference.ciphertextBytes) throw new IntegrityError("Ciphertext chunk length mismatch");
      const chunkBytes = ciphertext.byteLength - protocolDefaults.authenticationTagBytes;
      const binding = this.#domain("chunk", version, [index, chunkBytes]);
      try {
        return new Uint8Array(await crypto.subtle.decrypt(aad(binding, nonce(index)), key, ciphertext));
      } catch (cause) {
        throw new IntegrityError("Ciphertext chunk authentication failed", cause);
      }
    });
    let offset = 0;
    for (const chunk of plainChunks) {
      result.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return encoding === "deflate-raw" ? decompressDeflateRaw(result, plaintextLength) : result;
  }
}
