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
    const chunks: SealedOperation["chunks"] = [];
    if (bytes && bytes.byteLength !== 0) {
      const dataKey = await this.#key("version-data", input, salt);
      for (let offset = 0, index = 0; offset < size; offset += sliceSize, index++) {
        const plaintext = bytes.subarray(offset, Math.min(offset + sliceSize, size));
        const binding = this.#domain("chunk", input, [index, plaintext.byteLength]);
        const ciphertext = await crypto.subtle.encrypt(aad(binding, nonce(index)), dataKey, plaintext);
        chunks.push({ id: crypto.randomUUID(), bytes: new Uint8Array(ciphertext) });
      }
    }
    const pathCipher = await crypto.subtle.encrypt(aad(this.#domain("path", input)), pathKey, text.encode(portable.path));
    const plaintext = encode([1, base64url(new Uint8Array(pathCipher)), size]);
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
      const descriptorKey = await this.#key("descriptor", version, salt);
      const raw = await crypto.subtle.decrypt(aad(this.#binding(version)), descriptorKey, bytes.subarray(saltBytes));
      const values: unknown = JSON.parse(utf8.decode(raw));
      if (!Array.isArray(values) || values.length !== 3 || values[0] !== 1 || typeof values[1] !== "string" ||
          typeof values[2] !== "number" || !Number.isSafeInteger(values[2]) || values[2] < 0) throw new IntegrityError("Malformed descriptor");
      const rawPath = await crypto.subtle.decrypt(aad(this.#domain("path", version)), await this.#key("path", version, salt),
        fromBase64url(values[1]));
      const path = utf8.decode(rawPath);
      const portable = this.#paths.inspect(path);
      if (portable.kind !== "included" || portable.path !== path || (version.pathTag !== null && await this.pathTag(path) !== version.pathTag)) {
        throw new IntegrityError("Authenticated path does not match its tag or scope");
      }
      const plaintextBytes = values[2];
      const total = version.blobs.reduce((sum, { ciphertextBytes }) => sum + ciphertextBytes - protocolDefaults.authenticationTagBytes, 0);
      if (total !== plaintextBytes || total > protocolDefaults.maxPlaintextFileBytes) throw new IntegrityError("Authenticated length does not match chunks");
      return { path, plaintextBytes, download: (read) => this.#readContent(version, salt, plaintextBytes, read) };
    } catch (cause) {
      if (cause instanceof IntegrityError) throw cause;
      throw new IntegrityError("Descriptor authentication failed", cause);
    }
  }

  async #readContent(version: VersionDescriptor, salt: Uint8Array<ArrayBuffer>, length: number,
    read: (id: string) => Promise<Uint8Array<ArrayBuffer>>): Promise<Uint8Array<ArrayBuffer> | null> {
    if (version.kind === "delete") return null;
    const result = new Uint8Array(length);
    if (version.blobs.length === 0) return result;
    const key = await this.#key("version-data", version, salt);
    let offset = 0;
    for (const [index, reference] of version.blobs.entries()) {
      const ciphertext = await read(reference.id);
      if (ciphertext.byteLength !== reference.ciphertextBytes) throw new IntegrityError("Ciphertext chunk length mismatch");
      const plaintextBytes = ciphertext.byteLength - protocolDefaults.authenticationTagBytes;
      const binding = this.#domain("chunk", version, [index, plaintextBytes]);
      try {
        const plaintext = await crypto.subtle.decrypt(aad(binding, nonce(index)), key, ciphertext);
        result.set(new Uint8Array(plaintext), offset);
      } catch (cause) {
        throw new IntegrityError("Ciphertext chunk authentication failed", cause);
      }
      offset += plaintextBytes;
    }
    return result;
  }
}
