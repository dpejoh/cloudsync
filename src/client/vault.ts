import { contentDigest } from "./crypto.ts";
import type { Bytes, ObservedFile } from "./journal.ts";

export type LocalResult = "applied" | "changed" | "unsupported";

export interface FileStat {
  size: number;
  mtimeMs: number;
}

export interface LocalVault {
  list(): Promise<readonly string[]>;
  size?(path: string): Promise<number | null>;
  stat?(path: string): Promise<FileStat | null>;
  read(path: string): Promise<Bytes | null>;
  createExclusive(path: string, bytes: Bytes): Promise<LocalResult>;
  replaceIfUnchanged(path: string, expectedDigest: string, bytes: Bytes): Promise<LocalResult>;
  removeIfUnchanged(path: string, expectedDigest: string): Promise<LocalResult>;
}

export async function observeFile(vault: LocalVault, path: string): Promise<ObservedFile | null> {
  const bytes = await vault.read(path);
  return bytes === null ? null : { path, bytes, digest: await contentDigest(bytes) };
}
