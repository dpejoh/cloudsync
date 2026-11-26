import { constants } from "node:fs";
import { access, link, mkdir, open, readdir, unlink } from "node:fs/promises";
import { dirname, join } from "node:path";
import { protocolDefaults } from "../../protocol/v1.ts";
import { isId } from "../../protocol/validation.ts";
import type { BlobStore } from "../stores.ts";

function errorCode(error: unknown): string | undefined {
  return error instanceof Error && "code" in error && typeof error.code === "string" ? error.code : undefined;
}

async function removeIfPresent(path: string): Promise<void> {
  try {
    await unlink(path);
  } catch (error) {
    if (errorCode(error) !== "ENOENT") throw error;
  }
}

export async function syncDirectory(path: string): Promise<void> {
  const directory = await open(path, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
  try {
    await directory.sync();
  } finally {
    await directory.close();
  }
}

export class DiskBlobStore implements BlobStore {
  readonly #directory: string;

  private constructor(directory: string) {
    this.#directory = directory;
  }

  static async open(directory: string): Promise<DiskBlobStore> {
    const blobs = new DiskBlobStore(directory);
    await blobs.checkReady();
    for (const entry of await readdir(directory)) {
      if (entry.startsWith(".") && entry.endsWith(".upload") && isId(entry.slice(1, -7))) {
        await removeIfPresent(join(directory, entry));
      }
    }
    await syncDirectory(directory);
    return blobs;
  }

  static async initialize(directory: string): Promise<void> {
    await mkdir(directory, { mode: 0o700, recursive: true });
    await syncDirectory(directory);
    await syncDirectory(dirname(directory));
  }

  #path(objectKey: string): string {
    if (!isId(objectKey)) throw new Error("Invalid disk blob key");
    return join(this.#directory, objectKey);
  }

  async checkReady(): Promise<void> {
    await access(this.#directory, constants.R_OK | constants.W_OK | constants.X_OK);
  }

  async install(objectKey: string, bytes: Uint8Array<ArrayBuffer>): Promise<void> {
    const destination = this.#path(objectKey);
    const temporary = join(this.#directory, `.${crypto.randomUUID()}.upload`);
    const file = await open(temporary, "wx", 0o600);
    try {
      try {
        await file.writeFile(bytes);
        await file.sync();
      } finally {
        await file.close();
      }
      try {
        await link(temporary, destination);
      } catch (error) {
        if (errorCode(error) !== "EEXIST") throw error;
        const existing = await this.read(objectKey);
        if (existing.byteLength !== bytes.byteLength || existing.some((value, index) => value !== bytes[index])) {
          throw new Error("Disk blob differs from its staged bytes");
        }
      }
    } finally {
      await removeIfPresent(temporary);
      await syncDirectory(this.#directory);
    }
  }

  async read(objectKey: string): Promise<Uint8Array<ArrayBuffer>> {
    const file = await open(this.#path(objectKey), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      const stat = await file.stat();
      if (!stat.isFile() || stat.size < protocolDefaults.authenticationTagBytes || stat.size > protocolDefaults.maxCiphertextChunkBytes) {
        throw new Error("Disk blob has an invalid length");
      }
      const bytes = new Uint8Array(stat.size + 1);
      let offset = 0;
      while (offset < bytes.length) {
        const { bytesRead } = await file.read(bytes, offset, bytes.length - offset, offset);
        if (bytesRead === 0) break;
        offset += bytesRead;
      }
      if (offset !== stat.size) throw new Error("Disk blob length changed during read");
      return bytes.subarray(0, offset);
    } finally {
      await file.close();
    }
  }

  async remove(objectKey: string): Promise<void> {
    await removeIfPresent(this.#path(objectKey));
    await syncDirectory(this.#directory);
  }
}
