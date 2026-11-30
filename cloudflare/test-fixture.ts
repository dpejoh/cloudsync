import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { unstable_dev } from "./node_modules/wrangler/wrangler-dist/cli.js";
import type { Unstable_DevWorker } from "./node_modules/wrangler/wrangler-dist/cli.js";
import { digest, newSecret } from "../src/server/crypto.ts";
import type { OpenService, ServiceFixture } from "../tests/fixtures/service.ts";

const cloudflareDir = dirname(fileURLToPath(import.meta.url));
const workerEntry = join(cloudflareDir, "src/worker.ts");
const wranglerConfig = join(cloudflareDir, "wrangler.jsonc");

export const openService: OpenService = async (options): Promise<ServiceFixture> => {
  const persistDir = await mkdtemp(join(tmpdir(), "cloudsync-cf-"));
  const ownerCredential = newSecret();
  const ownerVerifier = await digest(ownerCredential);
  const vaultName = crypto.randomUUID();
  let worker: Unstable_DevWorker | undefined;

  const start = async () => {
    const vars: Record<string, string> = {
      OWNER_CREDENTIAL_VERIFIER: ownerVerifier,
      CLOUDSYNC_TEST_MODE: "1",
    };
    if (options.maxVaultCiphertextBytes !== undefined) vars.CLOUDSYNC_QUOTA_BYTES = String(options.maxVaultCiphertextBytes);
    if (options.requestsPerMinute !== undefined) vars.CLOUDSYNC_REQUESTS_PER_MINUTE = String(options.requestsPerMinute);
    worker = await unstable_dev(workerEntry, {
      config: wranglerConfig,
      persist: true,
      persistTo: persistDir,
      vars,
      logLevel: "error",
      experimental: { disableExperimentalWarning: true, disableDevRegistry: true },
    });
    await control("/__test/clock", { now: options.clock.now() });
  };

  const stop = async () => {
    const current = worker;
    worker = undefined;
    if (current) await current.stop();
  };

  const send = async (incoming: Request): Promise<Response> => {
    if (!worker) throw new Error("Cloudflare test fixture is stopped");
    const url = new URL(incoming.url);
    const headers = new Headers(incoming.headers);
    headers.set("x-cloudsync-vault", vaultName);
    const body = incoming.body === null ? null : new Uint8Array(await incoming.arrayBuffer());
    const target = `http://${worker.address}:${worker.port}${url.pathname}${url.search}`;
    const res = await fetch(target, {
      method: incoming.method,
      headers,
      body,
    });
    const resBytes = res.status === 204 ? null : new Uint8Array(await res.arrayBuffer());
    return new Response(resBytes, { status: res.status, headers: res.headers });
  };

  const control = async (path: string, payload: object): Promise<void> => {
    if (!worker) throw new Error("Cloudflare test fixture is stopped");
    const target = `http://${worker.address}:${worker.port}${path}`;
    const res = await fetch(target, {
      method: "POST",
      headers: { "content-type": "application/json", "x-cloudsync-vault": vaultName },
      body: JSON.stringify(payload),
    });
    if (!res.ok) throw new Error(`Cloudflare test control ${path} failed with ${res.status}`);
    await res.arrayBuffer();
  };

  await start();
  let lastClock = options.clock.now();
  let pendingControl: Promise<void> = Promise.resolve();

  const enqueueControl = (path: string, payload: object): Promise<void> => {
    const task = pendingControl.then(() => control(path, payload));
    pendingControl = task.catch(() => {});
    return task;
  };

  const syncClock = async () => {
    await pendingControl;
    const current = options.clock.now();
    if (current !== lastClock) {
      lastClock = current;
      await control("/__test/clock", { now: current });
    }
  };

  return {
    ownerCredential,
    async fetch(incoming: Request): Promise<Response> {
      await syncClock();
      return send(incoming);
    },
    async restart(): Promise<void> {
      await pendingControl;
      await stop();
      await start();
      lastClock = options.clock.now();
    },
    async collectGarbage(): Promise<void> {
      await syncClock();
      await control("/__test/gc", {});
    },
    setStoreAvailable(store, available) {
      void enqueueControl("/__test/availability", { store, available });
    },
    pauseBlobReclamation(blobId) {
      const setup = enqueueControl("/__test/pause-gc", { blobId });
      const claimed = setup.then(() => control("/__test/wait-gc-claimed", {}));
      return {
        claimed,
        release() {
          void control("/__test/release-gc", {});
        },
      };
    },
    async close(): Promise<void> {
      await pendingControl;
      await stop();
      await rm(persistDir, { recursive: true, force: true });
    },
  };
};
