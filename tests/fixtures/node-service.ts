import { mkdtemp, rm } from "node:fs/promises";
import type { Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ProtocolService } from "../../src/server/service.ts";
import type { BlobStore, VaultStore } from "../../src/server/stores.ts";
import { createHttpServer, listen } from "../../src/server/node/http.ts";
import { openStores, provisionOwner } from "../../src/server/node/runtime.ts";
import type { SqliteVaultStore } from "../../src/server/node/sqlite-vault.ts";
import { deferred } from "./protocol.ts";
import type { OpenService } from "./service.ts";

function checkAvailability<T extends object>(store: T, available: () => boolean): T {
  return new Proxy(store, {
    get(target, key) {
      const member: unknown = Reflect.get(target, key, target);
      if (typeof member !== "function") return member;
      return (...args: unknown[]) => {
        if (!available()) throw new Error("Synthetic store outage");
        return Reflect.apply(member, target, args);
      };
    },
  });
}

function stopHttp(server: Server): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  });
}

export const openService: OpenService = async ({ clock, maxVaultCiphertextBytes, requestsPerMinute }) => {
  const directory = await mkdtemp(join(tmpdir(), "cloudsync-service-"));
  const availability = { metadata: true, blobs: true };
  const pause = new Map<string, { claimed: ReturnType<typeof deferred>; release: ReturnType<typeof deferred> }>();
  const objects = new Map<string, string>();
  let active: { vault: SqliteVaultStore; service: ProtocolService; server: Server; origin: string } | undefined;

  const start = async () => {
    const stores = await openStores(directory, maxVaultCiphertextBytes === undefined ? undefined : { maxVaultCiphertextBytes });
    try {
      const accessible = checkAvailability(stores.vault as VaultStore, () => availability.metadata);
      const vault = new Proxy(accessible, {
        get(target, key) {
          if (key === "claimReclamation") {
            return async (now: number, protectedObjects: readonly string[]) => {
              const claimed = await target.claimReclamation(now, protectedObjects);
              for (const { id, objectKey } of claimed) objects.set(objectKey, id);
              return claimed;
            };
          }
          return Reflect.get(target, key);
        },
      });
      const disk = checkAvailability(stores.blobs, () => availability.blobs);
      const blobs: BlobStore = {
        checkReady: () => disk.checkReady(),
        install: (key, bytes) => disk.install(key, bytes),
        read: (key) => disk.read(key),
        async remove(key) {
          const id = objects.get(key);
          const waiting = id === undefined ? undefined : pause.get(id);
          if (waiting) {
            waiting.claimed.resolve();
            await waiting.release.promise;
          }
          await disk.remove(key);
          if (id !== undefined) pause.delete(id);
          objects.delete(key);
        },
      };
      const service = new ProtocolService({ vault, blobs, now: clock.now, ...(requestsPerMinute === undefined ? {} : { requestsPerMinute }) });
      const server = createHttpServer(service);
      const port = await listen(server, "127.0.0.1", 0);
      active = { vault: stores.vault, service, server, origin: `http://127.0.0.1:${port}` };
    } catch (error) {
      stores.vault.close();
      throw error;
    }
  };

  const stop = async () => {
    if (!active) return;
    const stopping = active;
    active = undefined;
    try {
      await stopHttp(stopping.server);
    } finally {
      stopping.vault.close();
    }
  };

  try {
    const { ownerCredential } = await provisionOwner(directory);
    await start();
    return {
      ownerCredential,
      async fetch(request) {
        if (!active) throw new Error("Synthetic service stopped");
        const url = new URL(request.url);
        return fetch(new Request(new URL(url.pathname + url.search, active.origin), request));
      },
      async restart() {
        await stop();
        await start();
      },
      async close() {
        for (const entry of pause.values()) entry.release.resolve();
        await stop();
        await rm(directory, { force: true, recursive: true });
      },
      async collectGarbage() {
        if (!active) throw new Error("Synthetic service stopped");
        await active.service.collectGarbage();
      },
      setStoreAvailable(store, available) {
        availability[store] = available;
      },
      pauseBlobReclamation(blobId) {
        if (pause.has(blobId)) throw new Error("Blob reclamation is already paused");
        const claimed = deferred();
        const release = deferred();
        pause.set(blobId, { claimed, release });
        return { claimed: claimed.promise, release: release.resolve };
      },
    };
  } catch (error) {
    await stop();
    await rm(directory, { force: true, recursive: true });
    throw error;
  }
};
