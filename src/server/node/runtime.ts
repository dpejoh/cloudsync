import { access, mkdir } from "node:fs/promises";
import { join } from "node:path";
import type { VaultLimits } from "../../protocol/v1.ts";
import { digest, newSecret } from "../crypto.ts";
import { DiskBlobStore, syncDirectory } from "./disk-blobs.ts";
import { SqliteVaultStore } from "./sqlite-vault.ts";

const metadataName = "vault.sqlite";

export async function provisionOwner(directory: string) {
  await mkdir(directory, { recursive: true, mode: 0o700 });
  await DiskBlobStore.initialize(join(directory, "blobs"));
  const metadata = new SqliteVaultStore(join(directory, metadataName));
  const ownerCredential = newSecret();
  try {
    const identity = metadata.provisionOwner(await digest(ownerCredential));
    await syncDirectory(directory);
    return { ...identity, ownerCredential };
  } finally {
    metadata.close();
  }
}

export async function openStores(directory: string, limits?: Partial<VaultLimits>) {
  const path = join(directory, metadataName);
  await access(path);
  const vault = new SqliteVaultStore(path, limits);
  try {
    vault.checkReady();
    const blobs = await DiskBlobStore.open(join(directory, "blobs"));
    return { vault, blobs };
  } catch (error) {
    vault.close();
    throw error;
  }
}
