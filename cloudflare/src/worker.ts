import { DurableObject } from "cloudflare:workers";
import { ProtocolService } from "../../src/server/service.ts";
import { DurableObjectVaultStore } from "./do-vault.ts";
import { R2BlobStore } from "./r2-blobs.ts";

const obsidianOrigins = ["app://obsidian.md", "capacitor://localhost", "http://localhost", "https://localhost"];
const browserHeaders = ["authorization", "content-type"];
const browserMethods = ["GET", "POST", "PUT", "DELETE"];
const gcIntervalMs = 60 * 60 * 1000;

export interface Env {
  VAULT: DurableObjectNamespace<CloudSyncVault>;
  BLOBS: R2Bucket;
  OWNER_CREDENTIAL_VERIFIER?: string;
  CLOUDSYNC_ALLOWED_ORIGINS?: string;
  CLOUDSYNC_QUOTA_BYTES?: string;
  CLOUDSYNC_REQUESTS_PER_MINUTE?: string;
  CLOUDSYNC_TEST_MODE?: string;
}

function parseOrigins(raw: string | undefined): Set<string> {
  if (!raw) return new Set(obsidianOrigins);
  const values = raw.split(",").map((origin) => origin.trim()).filter(Boolean);
  return new Set(values.length > 0 ? values : obsidianOrigins);
}

function withCors(response: Response, origin: string | null): Response {
  const headers = new Headers(response.headers);
  headers.set("vary", "Origin");
  if (origin !== null) {
    headers.set("access-control-allow-origin", origin);
    headers.set("access-control-expose-headers", "Retry-After");
  }
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

export class CloudSyncVault extends DurableObject<Env> {
  readonly #vault: DurableObjectVaultStore;
  readonly #blobs: R2BlobStore;
  readonly #service: ProtocolService;
  #clockOverride: number | null = null;
  #pausedBlobId: string | null = null;
  #pauseWasClaimed = false;
  #pauseClaimed: (() => void) | null = null;
  #pauseRelease: Promise<void> | null = null;
  #pauseResolve: (() => void) | null = null;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    const quota = env.CLOUDSYNC_QUOTA_BYTES ? Number(env.CLOUDSYNC_QUOTA_BYTES) : undefined;
    const requestsPerMinute = env.CLOUDSYNC_REQUESTS_PER_MINUTE ? Number(env.CLOUDSYNC_REQUESTS_PER_MINUTE) : undefined;
    this.#vault = new DurableObjectVaultStore(ctx.storage,
      quota !== undefined && Number.isSafeInteger(quota) && quota > 0 ? { maxVaultCiphertextBytes: quota } : {});
    if (env.OWNER_CREDENTIAL_VERIFIER) {
      this.#vault.ensureProvisioned(env.OWNER_CREDENTIAL_VERIFIER);
    }
    this.#blobs = new R2BlobStore(env.BLOBS);
    const wrappedBlobs = {
      checkReady: () => this.#blobs.checkReady(),
      install: (key: string, bytes: Uint8Array<ArrayBuffer>) => this.#blobs.install(key, bytes),
      read: (key: string) => this.#blobs.read(key),
      remove: async (key: string) => {
        if (this.#pausedBlobId !== null && this.#pauseRelease !== null) {
          this.#pauseWasClaimed = true;
          this.#pauseClaimed?.();
          this.#pauseClaimed = null;
          await this.#pauseRelease;
        }
        await this.#blobs.remove(key);
      },
    };
    this.#service = new ProtocolService({
      vault: this.#vault,
      blobs: wrappedBlobs,
      now: () => this.#clockOverride ?? Date.now(),
      ...(requestsPerMinute !== undefined && Number.isSafeInteger(requestsPerMinute) && requestsPerMinute > 0 ? { requestsPerMinute } : {}),
    });
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (this.env.CLOUDSYNC_TEST_MODE === "1" && url.pathname.startsWith("/__test/")) {
      return this.#handleTestControl(url.pathname, request);
    }
    if (request.method === "PUT" || request.method === "POST") {
      void this.#scheduleAlarm();
    }
    const clientIp = request.headers.get("cf-connecting-ip") ?? "cloudflare";
    return this.#service.handle(request, clientIp);
  }

  async alarm(): Promise<void> {
    await this.#service.collectGarbage();
  }

  async #scheduleAlarm(): Promise<void> {
    if (this.env.CLOUDSYNC_TEST_MODE === "1") return;
    const existing = await this.ctx.storage.getAlarm();
    if (existing === null) await this.ctx.storage.setAlarm(Date.now() + gcIntervalMs);
  }

  async #handleTestControl(pathname: string, request: Request): Promise<Response> {
    if (pathname === "/__test/provision" && request.method === "POST") {
      const { ownerVerifier } = await request.json() as { ownerVerifier: string };
      return Response.json(this.#vault.ensureProvisioned(ownerVerifier));
    }
    if (pathname === "/__test/clock" && request.method === "POST") {
      const { now } = await request.json() as { now: number };
      this.#clockOverride = now;
      return new Response(null, { status: 204 });
    }
    if (pathname === "/__test/gc" && request.method === "POST") {
      await this.#service.collectGarbage();
      return new Response(null, { status: 204 });
    }
    if (pathname === "/__test/availability" && request.method === "POST") {
      const { store, available } = await request.json() as { store: "metadata" | "blobs"; available: boolean };
      if (store === "metadata") this.#vault.setAvailable(available);
      else this.#blobs.setAvailable(available);
      return new Response(null, { status: 204 });
    }
    if (pathname === "/__test/pause-gc" && request.method === "POST") {
      const { blobId } = await request.json() as { blobId: string };
      this.#pausedBlobId = blobId;
      this.#pauseWasClaimed = false;
      this.#pauseRelease = new Promise<void>((resolve) => { this.#pauseResolve = resolve; });
      return new Response(null, { status: 204 });
    }
    if (pathname === "/__test/wait-gc-claimed" && request.method === "POST") {
      if (this.#pauseRelease === null) return Response.json({ claimed: false });
      if (!this.#pauseWasClaimed) {
        await new Promise<void>((resolve) => { this.#pauseClaimed = resolve; });
      }
      return Response.json({ claimed: true });
    }
    if (pathname === "/__test/release-gc" && request.method === "POST") {
      this.#pausedBlobId = null;
      this.#pauseWasClaimed = false;
      this.#pauseResolve?.();
      this.#pauseResolve = null;
      this.#pauseRelease = null;
      return new Response(null, { status: 204 });
    }
    return new Response(null, { status: 404 });
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const isTestControl = env.CLOUDSYNC_TEST_MODE === "1" && url.pathname.startsWith("/__test/");
    if (!isTestControl && url.pathname !== "/readyz" && !url.pathname.startsWith("/v1/")) {
      return new Response(null, { status: 404 });
    }
    const origins = parseOrigins(env.CLOUDSYNC_ALLOWED_ORIGINS);
    const origin = request.headers.get("origin");
    if (url.pathname.startsWith("/v1/")) {
      if (origin !== null && !origins.has(origin)) {
        return withCors(Response.json({ error: "forbidden" }, { status: 403 }), null);
      }
      if (request.method === "OPTIONS" && origin !== null) {
        const method = request.headers.get("access-control-request-method") ?? "";
        const headers = (request.headers.get("access-control-request-headers") ?? "")
          .split(",").map((header) => header.trim().toLowerCase()).filter(Boolean);
        if (!browserMethods.includes(method) || headers.some((header) => !browserHeaders.includes(header))) {
          return withCors(Response.json({ error: "forbidden" }, { status: 403 }), null);
        }
        return new Response(null, {
          status: 204,
          headers: {
            vary: "Origin",
            "access-control-allow-origin": origin,
            "access-control-allow-methods": browserMethods.join(", "),
            "access-control-allow-headers": browserHeaders.join(", "),
            "access-control-max-age": "600",
          },
        });
      }
    }
    const vaultName = env.CLOUDSYNC_TEST_MODE === "1" ? (request.headers.get("x-cloudsync-vault") ?? "default") : "primary";
    const stub = env.VAULT.get(env.VAULT.idFromName(vaultName));
    const response = await stub.fetch(request);
    return url.pathname.startsWith("/v1/") ? withCors(response, origin) : response;
  },
};
