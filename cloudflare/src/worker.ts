import { DurableObject } from "cloudflare:workers";
import { endpoints } from "../../src/protocol/v1.ts";
import type { VaultSummary } from "../../src/protocol/v1.ts";
import { ProtocolError, isId } from "../../src/protocol/validation.ts";
import { newSecret } from "../../src/server/crypto.ts";
import { ProtocolService } from "../../src/server/service.ts";
import type { CommitNotification, VaultRegistryHooks } from "../../src/server/service.ts";
import type { Authority } from "../../src/server/stores.ts";
import { DurableObjectVaultStore } from "./do-vault.ts";
import { R2BlobStore } from "./r2-blobs.ts";

const obsidianOrigins = ["app://obsidian.md", "capacitor://localhost", "http://localhost", "https://localhost"];
const browserHeaders = ["authorization", "content-type"];
const browserMethods = ["GET", "POST", "PUT", "PATCH", "DELETE"];
const gcIntervalMs = 6 * 60 * 60 * 1000;
const maxWakeFrameChars = 4096;
const internalDoHeader = "x-cs-internal-do-name";
const resolvedVaultCacheTtlMs = 5 * 60 * 1000;
const externalAuthCacheTtlMs = 60 * 1000;
const resolvedVaultCache = new Map<string, { targetDoName: string; expiresAt: number }>();

interface WakeAttachment {
  deviceId: string | null;
}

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
  if (response.status === 101) return response;
  const headers = new Headers(response.headers);
  headers.set("vary", "Origin");
  if (origin !== null) {
    headers.set("access-control-allow-origin", origin);
    headers.set("access-control-expose-headers", "Retry-After");
  }
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

function stripInternalHeaders(request: Request, targetUrl?: URL, extraHeaders?: Record<string, string>): Request {
  const headers = new Headers();
  request.headers.forEach((value, key) => {
    if (!key.toLowerCase().startsWith("x-cs-internal-")) {
      headers.append(key, value);
    }
  });
  if (extraHeaders) {
    for (const [key, value] of Object.entries(extraHeaders)) {
      headers.set(key, value);
    }
  }
  const init: RequestInit = {
    method: request.method,
    headers,
  };
  if (request.method !== "GET" && request.method !== "HEAD" && request.body !== null) {
    init.body = request.body;
  }
  return new Request(targetUrl ?? request.url, init);
}

function secondaryDoName(primaryDo: string, vaultId: string): string {
  return `${primaryDo}:vault:${vaultId}`;
}

export class CloudSyncVault extends DurableObject<Env> {
  readonly #vault: DurableObjectVaultStore;
  #blobs!: R2BlobStore;
  #service!: ProtocolService;
  #primaryDoName: string | null = null;
  #doName = "primary";
  #provisioned = false;
  #clockOverride: number | null = null;
  #pausedBlobId: string | null = null;
  #pauseWasClaimed = false;
  #pauseClaimed: (() => void) | null = null;
  #pauseRelease: Promise<void> | null = null;
  #pauseResolve: (() => void) | null = null;
  #alarmScheduled = false;
  readonly #externalAuthCache = new Map<string, { authority: Authority; expiresAt: number }>();

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
    const quota = env.CLOUDSYNC_QUOTA_BYTES ? Number(env.CLOUDSYNC_QUOTA_BYTES) : undefined;
    this.#vault = new DurableObjectVaultStore(ctx.storage,
      quota !== undefined && Number.isSafeInteger(quota) && quota > 0 ? { maxVaultCiphertextBytes: quota } : {});
    const config = this.#vault.secondaryConfig();
    this.#primaryDoName = config.primaryDo;
    this.#initService(config.blobPrefix ?? "blobs/", config.primaryDo);
  }

  #initService(blobPrefix: string, primaryDo: string | null): void {
    const requestsPerMinute = this.env.CLOUDSYNC_REQUESTS_PER_MINUTE ? Number(this.env.CLOUDSYNC_REQUESTS_PER_MINUTE) : undefined;
    const isTestMode = this.env.CLOUDSYNC_TEST_MODE === "1";
    this.#blobs = new R2BlobStore(this.env.BLOBS, blobPrefix, isTestMode);
    const wrappedBlobs = {
      checkReady: () => this.#blobs.checkReady(),
      install: (key: string, bytes: Uint8Array<ArrayBuffer>) => this.#blobs.install(key, bytes),
      read: (key: string) => this.#blobs.read(key),
      ...(isTestMode ? {} : { readStream: (key: string, expectedBytes: number) => this.#blobs.readStream(key, expectedBytes) }),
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
    const registry: VaultRegistryHooks | undefined = primaryDo === null
      ? {
          listVaults: () => this.#listVaults(),
          createVault: (encryptedName, vaultId) => this.#createVault(encryptedName, vaultId),
          updateVaultName: (vaultId, encryptedName) => this.#updateVaultName(vaultId, encryptedName),
        }
      : undefined;
    const authenticateExternal = primaryDo !== null
      ? async (verifier: string): Promise<Authority | null> => {
          const useCache = this.env.CLOUDSYNC_TEST_MODE !== "1";
          const now = Date.now();
          if (useCache) {
            const cached = this.#externalAuthCache.get(verifier);
            if (cached && cached.expiresAt > now) {
              return cached.authority;
            }
            if (cached) this.#externalAuthCache.delete(verifier);
          }
          const stub = this.env.VAULT.get(this.env.VAULT.idFromName(primaryDo));
          const res = await stub.fetch("https://internal/__internal/auth", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ verifier }),
          });
          if (!res.ok) return null;
          const body = await res.json() as { authority: Authority | null };
          if (useCache && body.authority !== null) {
            if (this.#externalAuthCache.size >= 256) {
              const oldest = this.#externalAuthCache.keys().next().value;
              if (oldest !== undefined) this.#externalAuthCache.delete(oldest);
            }
            this.#externalAuthCache.set(verifier, { authority: body.authority, expiresAt: now + externalAuthCacheTtlMs });
          }
          return body.authority;
        }
      : undefined;

    this.#service = new ProtocolService({
      vault: this.#vault,
      blobs: wrappedBlobs,
      now: () => this.#clockOverride ?? Date.now(),
      onCommit: (event) => this.#broadcastCommit(event),
      onRevoke: (deviceId) => {
        this.#closeRevoked(deviceId);
        if (this.#primaryDoName === null) {
          this.ctx.waitUntil(this.#fanOutRevoke(deviceId));
        }
      },
      ...(registry ? { registry } : {}),
      ...(authenticateExternal ? { authenticateExternal } : {}),
      ...(requestsPerMinute !== undefined && Number.isSafeInteger(requestsPerMinute) && requestsPerMinute > 0 ? { requestsPerMinute } : {}),
    });
  }

  #ensurePrimaryProvisioned(): void {
    if (this.#provisioned || this.#primaryDoName !== null) return;
    if (this.env.OWNER_CREDENTIAL_VERIFIER) {
      this.#vault.ensureProvisioned(this.env.OWNER_CREDENTIAL_VERIFIER);
    }
    this.#provisioned = true;
  }

  async #listVaults(): Promise<VaultSummary[]> {
    const results: VaultSummary[] = [this.#vault.vaultSummary()];
    const registered = this.#vault.listRegisteredVaultIds();
    for (const entry of registered) {
      const stub = this.env.VAULT.get(this.env.VAULT.idFromName(secondaryDoName(this.#doName, entry.vaultId)));
      const res = await stub.fetch("https://internal/__internal/summary");
      if (res.ok) {
        results.push(await res.json() as VaultSummary);
      }
    }
    return results;
  }

  async #createVault(encryptedName: string, requestedVaultId?: string): Promise<VaultSummary> {
    const primarySummary = this.#vault.vaultSummary();
    const vaultId = requestedVaultId ?? crypto.randomUUID();
    if (!isId(vaultId)) throw new ProtocolError("invalid_input");
    const registered = this.#vault.listRegisteredVaultIds();
    if (vaultId === primarySummary.vaultId || registered.some((entry) => entry.vaultId === vaultId)) {
      throw new ProtocolError("name_conflict");
    }
    const stub = this.env.VAULT.get(this.env.VAULT.idFromName(secondaryDoName(this.#doName, vaultId)));
    const res = await stub.fetch("https://internal/__internal/init", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        vaultId,
        encryptedName,
        primaryDo: this.#doName,
        blobPrefix: `blobs/${vaultId}/`,
      }),
    });
    if (!res.ok) throw new ProtocolError("unavailable");
    const summary = await res.json() as VaultSummary;
    this.#vault.registerVault(vaultId, encryptedName, summary.createdAtMs);
    return summary;
  }

  async #updateVaultName(vaultId: string, encryptedName: string): Promise<VaultSummary> {
    if (!isId(vaultId)) throw new ProtocolError("invalid_input");
    const primarySummary = this.#vault.vaultSummary();
    if (vaultId === primarySummary.vaultId) {
      return this.#vault.setEncryptedName(encryptedName);
    }
    const registered = this.#vault.listRegisteredVaultIds();
    if (!registered.some((entry) => entry.vaultId === vaultId)) {
      throw new ProtocolError("not_found");
    }
    const stub = this.env.VAULT.get(this.env.VAULT.idFromName(secondaryDoName(this.#doName, vaultId)));
    const res = await stub.fetch("https://internal/__internal/rename", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ encryptedName }),
    });
    if (!res.ok) throw new ProtocolError("unavailable");
    const summary = await res.json() as VaultSummary;
    this.#vault.registerVault(vaultId, encryptedName, summary.createdAtMs);
    return summary;
  }

  async #fanOutRevoke(deviceId: string): Promise<void> {
    const registered = this.#vault.listRegisteredVaultIds();
    await Promise.allSettled(registered.map(async (entry) => {
      const stub = this.env.VAULT.get(this.env.VAULT.idFromName(secondaryDoName(this.#doName, entry.vaultId)));
      await stub.fetch("https://internal/__internal/revoke", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ deviceId }),
      });
    }));
  }

  async #handleInternal(pathname: string, request: Request): Promise<Response> {
    if (pathname === "/__internal/init" && request.method === "POST") {
      const body = await request.json() as {
        vaultId: string;
        encryptedName: string;
        primaryDo: string;
        blobPrefix: string;
      };
      this.#vault.setSecondaryConfig(body.blobPrefix, body.primaryDo);
      this.#vault.ensureProvisioned(newSecret(), body.vaultId, body.encryptedName);
      this.#primaryDoName = body.primaryDo;
      this.#provisioned = true;
      this.#initService(body.blobPrefix, body.primaryDo);
      return Response.json(this.#vault.vaultSummary());
    }
    this.#ensurePrimaryProvisioned();
    if (pathname === "/__internal/summary" && request.method === "GET") {
      return Response.json(this.#vault.vaultSummary());
    }
    if (pathname === "/__internal/rename" && request.method === "POST") {
      const { encryptedName } = await request.json() as { encryptedName: string };
      return Response.json(this.#vault.setEncryptedName(encryptedName));
    }
    if (pathname === "/__internal/auth" && request.method === "POST") {
      const { verifier } = await request.json() as { verifier: string };
      return Response.json({ authority: this.#vault.authenticate(verifier) });
    }
    if (pathname === "/__internal/resolve-vault" && request.method === "GET") {
      const url = new URL(request.url);
      const vaultId = url.searchParams.get("vaultId") ?? "";
      const primaryDo = url.searchParams.get("primaryDo") ?? this.#doName;
      this.#doName = primaryDo;
      if (!isId(vaultId)) return Response.json({ error: "invalid_input" }, { status: 400 });
      const primaryId = this.#vault.vaultSummary().vaultId;
      if (vaultId === primaryId) return Response.json({ targetDoName: primaryDo });
      const registered = this.#vault.listRegisteredVaultIds();
      if (registered.some((entry) => entry.vaultId === vaultId)) {
        return Response.json({ targetDoName: secondaryDoName(primaryDo, vaultId) });
      }
      return Response.json({ error: "not_found" }, { status: 404 });
    }
    if (pathname === "/__internal/revoke" && request.method === "POST") {
      const { deviceId } = await request.json() as { deviceId: string };
      this.#closeRevoked(deviceId);
      return new Response(null, { status: 204 });
    }
    return new Response(null, { status: 404 });
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const passedName = request.headers.get(internalDoHeader);
    if (passedName) this.#doName = passedName;
    if (url.pathname.startsWith("/__internal/")) {
      return this.#handleInternal(url.pathname, request);
    }
    if (this.env.CLOUDSYNC_TEST_MODE === "1" && url.pathname.startsWith("/__test/")) {
      return this.#handleTestControl(url.pathname, request);
    }
    this.#ensurePrimaryProvisioned();
    if (url.pathname === endpoints.wake) {
      if (request.method !== "GET" || request.headers.get("upgrade")?.toLowerCase() !== "websocket") {
        return new Response(null, { status: 426, headers: { upgrade: "websocket" } });
      }
      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair) as [WebSocket, WebSocket];
      this.ctx.acceptWebSocket(server);
      server.serializeAttachment({ deviceId: null } satisfies WakeAttachment);
      return new Response(null, { status: 101, webSocket: client });
    }
    if (request.method === "PUT" || request.method === "POST") {
      void this.#scheduleAlarm();
    }
    const clientIp = request.headers.get("cf-connecting-ip") ?? "cloudflare";
    return this.#service.handle(request, clientIp);
  }

  async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    if (typeof message !== "string" || message.length > maxWakeFrameChars) {
      ws.close(1008, "Invalid frame");
      return;
    }
    const attachment = ws.deserializeAttachment() as WakeAttachment | null;
    if (message === "ping") {
      if (attachment?.deviceId) ws.send("pong");
      return;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(message);
    } catch {
      if (!attachment?.deviceId) ws.close(1008, "Invalid auth frame");
      return;
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      if (!attachment?.deviceId) ws.close(1008, "Invalid auth frame");
      return;
    }
    const { type, credential, ciphertext } = parsed as Record<string, unknown>;
    if (attachment?.deviceId) {
      if (type === "presence" && typeof ciphertext === "string" && ciphertext.length > 0 && ciphertext.length <= 2048) {
        const payload = JSON.stringify({ type: "presence", deviceId: attachment.deviceId, ciphertext });
        for (const peer of this.ctx.getWebSockets()) {
          const peerInfo = peer.deserializeAttachment() as WakeAttachment | null;
          if (peerInfo?.deviceId && peerInfo.deviceId !== attachment.deviceId) {
            try { peer.send(payload); } catch { /* closing */ }
          }
        }
      }
      return;
    }
    if (type !== "auth") {
      ws.close(1008, "Authentication required");
      return;
    }
    this.#ensurePrimaryProvisioned();
    const authenticated = await this.#service.authenticateWakeDevice(credential);
    if (!authenticated) {
      ws.close(1008, "Unauthenticated");
      return;
    }
    const wasOnline = this.#distinctOnlineDevices(ws).has(authenticated.deviceId);
    ws.serializeAttachment({ deviceId: authenticated.deviceId } satisfies WakeAttachment);
    const distinctDevices = this.#distinctOnlineDevices();
    ws.send(JSON.stringify({
      type: "ready",
      revision: authenticated.revision,
      generation: authenticated.generation,
      peers: Math.max(0, distinctDevices.size - 1),
    }));
    if (!wasOnline) {
      this.#broadcastPeerCounts(undefined, authenticated.deviceId);
    }
  }

  #distinctOnlineDevices(excludeWs?: WebSocket): Set<string> {
    const ids = new Set<string>();
    for (const socket of this.ctx.getWebSockets()) {
      if (socket === excludeWs) continue;
      const info = socket.deserializeAttachment() as WakeAttachment | null;
      if (info?.deviceId) ids.add(info.deviceId);
    }
    return ids;
  }

  #broadcastPeerCounts(excludeWs?: WebSocket, excludeDeviceId?: string): void {
    const distinct = this.#distinctOnlineDevices(excludeWs);
    const count = Math.max(0, distinct.size - 1);
    const payload = JSON.stringify({ type: "peers", count });
    for (const socket of this.ctx.getWebSockets()) {
      if (socket === excludeWs) continue;
      const info = socket.deserializeAttachment() as WakeAttachment | null;
      if (info?.deviceId && info.deviceId !== excludeDeviceId) {
        try { socket.send(payload); } catch { /* closing */ }
      }
    }
  }

  #broadcastPresenceGone(ws: WebSocket): void {
    const attachment = ws.deserializeAttachment() as WakeAttachment | null;
    if (!attachment?.deviceId) return;
    const goneId = attachment.deviceId;
    const remaining = this.#distinctOnlineDevices(ws);
    if (remaining.has(goneId)) return;
    const payload = JSON.stringify({ type: "presence_gone", deviceId: goneId });
    for (const peer of this.ctx.getWebSockets()) {
      if (peer === ws) continue;
      const peerInfo = peer.deserializeAttachment() as WakeAttachment | null;
      if (peerInfo?.deviceId && peerInfo.deviceId !== goneId) {
        try { peer.send(payload); } catch { /* closing */ }
      }
    }
    this.#broadcastPeerCounts(ws);
  }

  webSocketClose(ws: WebSocket): void {
    this.#broadcastPresenceGone(ws);
    try { ws.close(); } catch { /* already closed */ }
  }

  webSocketError(ws: WebSocket): void {
    this.#broadcastPresenceGone(ws);
    try { ws.close(1011, "Socket error"); } catch { /* already closed */ }
  }

  #broadcastCommit(event: CommitNotification): void {
    const payload = JSON.stringify({
      type: "changed",
      revision: event.revision,
      generation: event.generation,
    });
    for (const ws of this.ctx.getWebSockets()) {
      const attachment = ws.deserializeAttachment() as WakeAttachment | null;
      if (attachment?.deviceId && attachment.deviceId !== event.deviceId) {
        try { ws.send(payload); } catch { /* closing */ }
      }
    }
  }

  #closeRevoked(deviceId: string): void {
    for (const [key, entry] of this.#externalAuthCache) {
      if (entry.authority.kind === "device" && entry.authority.deviceId === deviceId) {
        this.#externalAuthCache.delete(key);
      }
    }
    for (const ws of this.ctx.getWebSockets()) {
      const attachment = ws.deserializeAttachment() as WakeAttachment | null;
      if (attachment?.deviceId === deviceId) {
        try { ws.close(1008, "Device revoked"); } catch { /* already closed */ }
      }
    }
  }

  async alarm(): Promise<void> {
    this.#alarmScheduled = false;
    await this.#service.collectGarbage();
  }

  async #scheduleAlarm(): Promise<void> {
    if (this.env.CLOUDSYNC_TEST_MODE === "1" || this.#alarmScheduled) return;
    const existing = await this.ctx.storage.getAlarm();
    if (existing === null) await this.ctx.storage.setAlarm(Date.now() + gcIntervalMs);
    this.#alarmScheduled = true;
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
    if (url.pathname.startsWith("/__internal/")) {
      return new Response(null, { status: 404 });
    }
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
            "access-control-max-age": "7200",
          },
        });
      }
    }

    const primaryDo = env.CLOUDSYNC_TEST_MODE === "1" ? (request.headers.get("x-cloudsync-vault") ?? "default") : "primary";
    const primaryStub = env.VAULT.get(env.VAULT.idFromName(primaryDo));

    const multiMatch = url.pathname.match(/^\/v1\/vaults\/([^/]+)\/(.+)$/);
    if (multiMatch) {
      const [, vaultId, rest] = multiMatch;
      if (!vaultId || !rest || !isId(vaultId)) {
        return withCors(Response.json({ error: "invalid_input" }, { status: 400 }), origin);
      }
      const cacheKey = `${primaryDo}:${vaultId}`;
      const useCache = env.CLOUDSYNC_TEST_MODE !== "1";
      const now = Date.now();
      let targetDoName: string | undefined;
      if (useCache) {
        const cached = resolvedVaultCache.get(cacheKey);
        if (cached && cached.expiresAt > now) {
          targetDoName = cached.targetDoName;
        } else if (cached) {
          resolvedVaultCache.delete(cacheKey);
        }
      }
      if (!targetDoName) {
        const resolveUrl = `https://internal/__internal/resolve-vault?vaultId=${encodeURIComponent(vaultId)}&primaryDo=${encodeURIComponent(primaryDo)}`;
        const resolved = await primaryStub.fetch(resolveUrl);
        if (!resolved.ok) {
          return withCors(resolved, origin);
        }
        ({ targetDoName } = await resolved.json() as { targetDoName: string });
        if (useCache) {
          if (resolvedVaultCache.size >= 256) {
            const oldest = resolvedVaultCache.keys().next().value;
            if (oldest !== undefined) resolvedVaultCache.delete(oldest);
          }
          resolvedVaultCache.set(cacheKey, { targetDoName, expiresAt: now + resolvedVaultCacheTtlMs });
        }
      }
      const rewrittenUrl = new URL(request.url);
      rewrittenUrl.pathname = `/v1/vault/${rest}`;
      const targetStub = env.VAULT.get(env.VAULT.idFromName(targetDoName));
      const isUpgrade = request.headers.get("upgrade")?.toLowerCase() === "websocket";
      const forwarded = isUpgrade
        ? new Request(rewrittenUrl, request)
        : stripInternalHeaders(request, rewrittenUrl, { [internalDoHeader]: targetDoName });
      const response = await targetStub.fetch(forwarded);
      return withCors(response, origin);
    }

    const isUpgrade = request.headers.get("upgrade")?.toLowerCase() === "websocket";
    const forwarded = isUpgrade
      ? request
      : stripInternalHeaders(request, undefined, { [internalDoHeader]: primaryDo });
    const response = await primaryStub.fetch(forwarded);
    return url.pathname.startsWith("/v1/") ? withCors(response, origin) : response;
  },
};
