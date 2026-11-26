import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";

export function lockStorage(directory: string): () => void {
  const lock = new DatabaseSync(join(directory, ".cloudsync-lock.sqlite"), { timeout: 0 });
  try {
    lock.exec("PRAGMA journal_mode = DELETE; BEGIN EXCLUSIVE");
  } catch (error) {
    lock.close();
    throw new Error("CloudSync data directory is in use or cannot be locked", { cause: error });
  }
  return () => lock.close();
}
