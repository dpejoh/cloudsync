import type { Bytes, JournalStorage } from "../client/journal.ts";

const storeName = "checkpoints";
const blobStoreName = "blobs";
const envelope = new Uint8Array([1]);
const textEncoder = new TextEncoder();

function transactionDone(transaction: IDBTransaction): Promise<void> {
  return new Promise((resolve, reject) => {
    transaction.oncomplete = () => resolve();
    transaction.onabort = () => reject(transaction.error ?? new Error("Journal transaction was aborted"));
    transaction.onerror = () => reject(transaction.error ?? new Error("Journal transaction failed"));
  });
}

function blobAad(deviceId: string, id: string): Bytes {
  return textEncoder.encode(`cloudsync-journal-blob-v1:${deviceId}:${id}`);
}

export class EncryptedIndexedJournal implements JournalStorage {
  readonly #db: IDBDatabase;
  readonly #deviceId: string;
  readonly #key: CryptoKey;

  private constructor(db: IDBDatabase, deviceId: string, key: CryptoKey) {
    this.#db = db;
    this.#deviceId = deviceId;
    this.#key = key;
  }

  static async open(deviceId: string, key: CryptoKey, factory: IDBFactory = indexedDB): Promise<EncryptedIndexedJournal> {
    const db = await new Promise<IDBDatabase>((resolve, reject) => {
      const request = factory.open("cloudsync-journal", 2);
      let blocked = false;
      request.onupgradeneeded = () => {
        if (!request.result.objectStoreNames.contains(storeName)) request.result.createObjectStore(storeName);
        if (!request.result.objectStoreNames.contains(blobStoreName)) request.result.createObjectStore(blobStoreName);
      };
      request.onsuccess = () => {
        if (blocked) request.result.close();
        else resolve(request.result);
      };
      request.onerror = () => reject(request.error ?? new Error("CloudSync journal could not open"));
      request.onblocked = () => {
        blocked = true;
        reject(new Error("Another Obsidian window is using an older CloudSync journal"));
      };
    });
    db.onversionchange = () => db.close();
    return new EncryptedIndexedJournal(db, deviceId, key);
  }

  close(): void {
    this.#db.close();
  }

  async #encryptRecord(bytes: Bytes, additionalData: Bytes): Promise<ArrayBuffer> {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData }, this.#key, bytes));
    const stored = new Uint8Array(13 + ciphertext.byteLength);
    stored.set(envelope);
    stored.set(iv, 1);
    stored.set(ciphertext, 13);
    return stored.buffer;
  }

  async #decryptRecord(stored: unknown, additionalData: Bytes): Promise<Bytes | null> {
    if (stored === undefined) return null;
    if (!(stored instanceof ArrayBuffer) || stored.byteLength < 29) throw new Error("CloudSync journal is damaged");
    const data = new Uint8Array(stored);
    if (data[0] !== 1) throw new Error("Unsupported CloudSync journal format");
    try {
      return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: data.subarray(1, 13), additionalData },
        this.#key, data.subarray(13)));
    } catch {
      throw new Error("CloudSync journal could not be authenticated");
    }
  }

  async read(): Promise<Bytes | null> {
    const transaction = this.#db.transaction(storeName, "readonly");
    const done = transactionDone(transaction);
    const request = transaction.objectStore(storeName).get(this.#deviceId);
    await done;
    return this.#decryptRecord(request.result, envelope);
  }

  async replace(bytes: Bytes): Promise<void> {
    const payload = await this.#encryptRecord(bytes, envelope);
    const transaction = this.#db.transaction(storeName, "readwrite", { durability: "strict" });
    const done = transactionDone(transaction);
    try { transaction.objectStore(storeName).put(payload, this.#deviceId); }
    catch (error) {
      transaction.abort();
      await done.catch(() => {});
      throw error;
    }
    await done;
  }

  #blobKey(id: string): string {
    return `${this.#deviceId}:${id}`;
  }

  async readBlob(id: string): Promise<Bytes | null> {
    const transaction = this.#db.transaction(blobStoreName, "readonly");
    const done = transactionDone(transaction);
    const request = transaction.objectStore(blobStoreName).get(this.#blobKey(id));
    await done;
    return this.#decryptRecord(request.result, blobAad(this.#deviceId, id));
  }

  async writeBlob(id: string, bytes: Bytes): Promise<void> {
    const payload = await this.#encryptRecord(bytes, blobAad(this.#deviceId, id));
    const transaction = this.#db.transaction(blobStoreName, "readwrite", { durability: "strict" });
    const done = transactionDone(transaction);
    try { transaction.objectStore(blobStoreName).put(payload, this.#blobKey(id)); }
    catch (error) {
      transaction.abort();
      await done.catch(() => {});
      throw error;
    }
    await done;
  }

  async pruneBlobs(keep: ReadonlySet<string>): Promise<void> {
    const prefix = `${this.#deviceId}:`;
    const transaction = this.#db.transaction(blobStoreName, "readwrite");
    const done = transactionDone(transaction);
    const store = transaction.objectStore(blobStoreName);
    const range = IDBKeyRange.bound(prefix, `${prefix}\uffff`);
    await new Promise<void>((resolve, reject) => {
      const request = store.getAllKeys(range);
      request.onsuccess = () => {
        for (const rawKey of request.result) {
          if (typeof rawKey !== "string" || !rawKey.startsWith(prefix)) continue;
          const id = rawKey.slice(prefix.length);
          if (!keep.has(id)) store.delete(rawKey);
        }
        resolve();
      };
      request.onerror = () => reject(request.error ?? new Error("Could not list journal blobs"));
    });
    await done;
  }
}
