import { protocolDefaults } from "../../src/protocol/v1.ts";
import { isId } from "../../src/protocol/validation.ts";
import type { BlobStore } from "../../src/server/stores.ts";

export class R2BlobStore implements BlobStore {
  readonly #bucket: R2Bucket;
  readonly #prefix: string;
  readonly #probeOnCheck: boolean;
  #available = true;

  constructor(bucket: R2Bucket, prefix = "blobs/", probeOnCheck = false) {
    this.#bucket = bucket;
    this.#prefix = prefix;
    this.#probeOnCheck = probeOnCheck;
  }

  setAvailable(available: boolean): void {
    this.#available = available;
  }

  #key(objectKey: string): string {
    if (!isId(objectKey)) throw new Error("Invalid R2 blob key");
    return `${this.#prefix}${objectKey}`;
  }

  async checkReady(): Promise<void> {
    if (!this.#available) throw new Error("R2 blob store is unavailable");
    if (this.#probeOnCheck) {
      await this.#bucket.head(`${this.#prefix}.ready-check`);
    }
  }

  async readStream(objectKey: string, expectedBytes: number): Promise<ReadableStream<Uint8Array> | null> {
    if (!this.#available) throw new Error("R2 blob store is unavailable");
    const object = await this.#bucket.get(this.#key(objectKey));
    if (!object || !object.body) throw new Error("R2 blob is missing");
    if (object.size !== expectedBytes || object.size < protocolDefaults.authenticationTagBytes ||
        object.size > protocolDefaults.maxCiphertextChunkBytes) {
      throw new Error("R2 blob has an invalid length");
    }
    return object.body;
  }

  async install(objectKey: string, bytes: Uint8Array<ArrayBuffer>): Promise<void> {
    if (!this.#available) throw new Error("R2 blob store is unavailable");
    const key = this.#key(objectKey);
    const created = await this.#bucket.put(key, bytes, {
      httpMetadata: { contentType: "application/octet-stream" },
      onlyIf: { etagDoesNotMatch: "*" },
    });
    if (created !== null) return;
    const existing = await this.read(objectKey);
    if (existing.byteLength !== bytes.byteLength || existing.some((value, index) => value !== bytes[index])) {
      throw new Error("R2 blob differs from its staged bytes");
    }
  }

  async read(objectKey: string): Promise<Uint8Array<ArrayBuffer>> {
    if (!this.#available) throw new Error("R2 blob store is unavailable");
    const object = await this.#bucket.get(this.#key(objectKey));
    if (!object) throw new Error("R2 blob is missing");
    if (object.size < protocolDefaults.authenticationTagBytes || object.size > protocolDefaults.maxCiphertextChunkBytes) {
      throw new Error("R2 blob has an invalid length");
    }
    const bytes = new Uint8Array(await object.arrayBuffer());
    if (bytes.byteLength !== object.size) throw new Error("R2 blob length changed during read");
    return bytes;
  }

  async remove(objectKey: string): Promise<void> {
    if (!this.#available) throw new Error("R2 blob store is unavailable");
    await this.#bucket.delete(this.#key(objectKey));
  }
}
