import { endpoints, errorStatus, protocolDefaults } from "../protocol/v1.ts";
import type { ErrorCode, ErrorResponse } from "../protocol/v1.ts";
import { ProtocolError, canonicalCommit, isId, isSecret, parseCommitRequest, parseConfirmKeyRequest, parsePageQuery, parseRedeemRequest } from "../protocol/validation.ts";
import { digest, newSecret } from "./crypto.ts";
import type { Authority, BlobStore, VaultStore } from "./stores.ts";

const commitBodyLimit = 64 * 1024;
const enrollmentBodyLimit = 1024;

function json(body: object, status = 200, headers: Record<string, string> = {}): Response {
  return Response.json(body, { status, headers: { "cache-control": "no-store", ...headers } });
}

function failure(error: ErrorCode, hints: Omit<ErrorResponse, "error"> = {}): Response {
  const headers: Record<string, string> = {};
  if (hints.retryAfterSeconds !== undefined) headers["retry-after"] = String(hints.retryAfterSeconds);
  return json({ error, ...hints }, errorStatus[error], headers);
}

function empty(): Response {
  return new Response(null, { status: 204, headers: { "cache-control": "no-store" } });
}

async function readBody(request: Request, limit: number): Promise<Uint8Array<ArrayBuffer>> {
  const length = request.headers.get("content-length");
  if (length !== null) {
    if (String(Number(length)) !== length || !Number.isSafeInteger(Number(length)) || Number(length) < 0) {
      throw new ProtocolError("invalid_input");
    }
    if (Number(length) > limit) throw new ProtocolError("limit_exceeded");
  }
  if (request.body === null) return new Uint8Array();

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) break;
      total += chunk.value.byteLength;
      if (total > limit) {
        void reader.cancel().catch(() => {});
        throw new ProtocolError("limit_exceeded");
      }
      chunks.push(chunk.value);
    }
  } catch (error) {
    if (error instanceof ProtocolError) throw error;
    throw new ProtocolError("invalid_input");
  } finally {
    reader.releaseLock();
  }

  if (length !== null && total !== Number(length)) throw new ProtocolError("invalid_input");
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return bytes;
}

function requireMediaType(request: Request, type: string): void {
  if (request.headers.get("content-type")?.split(";", 1)[0]?.trim().toLowerCase() !== type) {
    throw new ProtocolError("invalid_input");
  }
}

async function readJson(request: Request, limit: number): Promise<unknown> {
  requireMediaType(request, "application/json");
  const bytes = await readBody(request, limit);
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)) as unknown;
  } catch {
    throw new ProtocolError("invalid_input");
  }
}

export interface ServiceOptions {
  vault: VaultStore;
  blobs: BlobStore;
  now?: () => number;
  requestsPerMinute?: number;
  enrollmentRequestsPerMinute?: number;
}

export class ProtocolService {
  readonly #vault: VaultStore;
  readonly #blobs: BlobStore;
  readonly #now: () => number;
  readonly #requestsPerMinute: number;
  readonly #enrollmentRequestsPerMinute: number;
  readonly #uploads = new Map<string, number>();
  #collection: Promise<void> | undefined;

  constructor(options: ServiceOptions) {
    this.#vault = options.vault;
    this.#blobs = options.blobs;
    this.#now = options.now ?? Date.now;
    this.#requestsPerMinute = options.requestsPerMinute ?? 600;
    this.#enrollmentRequestsPerMinute = options.enrollmentRequestsPerMinute ?? 30;
  }

  async checkReady(): Promise<void> {
    await Promise.all([this.#vault.checkReady(), this.#blobs.checkReady()]);
  }

  async #authority(request: Request): Promise<Authority> {
    const authorization = request.headers.get("authorization");
    const credential = authorization?.match(/^Bearer ([A-Za-z0-9_-]+)$/i)?.[1];
    if (!isSecret(credential)) throw new ProtocolError("unauthenticated");
    const authority = await this.#vault.authenticate(await digest(credential));
    if (!authority) throw new ProtocolError("unauthenticated");
    return authority;
  }

  async handle(request: Request, clientAddress = "local"): Promise<Response> {
    try {
      const url = new URL(request.url);
      const { pathname, searchParams } = url;
      const method = request.method;
      const now = this.#now();
      if (method === "GET" && pathname === "/readyz") {
        await this.checkReady();
        return empty();
      }
      if (pathname === endpoints.redeem && method === "POST") {
        const retry = await this.#vault.recordRequest(`enrollment:${clientAddress}`, now, this.#enrollmentRequestsPerMinute);
        if (retry !== null) return failure("throttled", { retryAfterSeconds: retry });
        if (url.search !== "") throw new ProtocolError("invalid_input");
        const { invitation } = parseRedeemRequest(await readJson(request, enrollmentBodyLimit));
        const deviceId = crypto.randomUUID();
        const deviceCredential = newSecret();
        const identity = await this.#vault.redeemInvitation(await digest(invitation), deviceId, await digest(deviceCredential), this.#now());
        return json({ ...identity, deviceId, deviceCredential });
      }

      const authority = await this.#authority(request);
      const bucket = authority.kind === "owner" ? "owner" : `device:${authority.deviceId}`;
      const retry = await this.#vault.recordRequest(bucket, now, this.#requestsPerMinute);
      if (retry !== null) return failure("throttled", { retryAfterSeconds: retry });

      const devicePath = pathname.match(/^\/v1\/devices\/([^/]+)$/)?.[1];
      if (pathname === endpoints.invitations || pathname === endpoints.devices || devicePath !== undefined) {
        if (authority.kind !== "owner") throw new ProtocolError("forbidden");
        if (url.search !== "" || (await readBody(request, 0)).byteLength !== 0) throw new ProtocolError("invalid_input");
        if (method === "POST" && pathname === endpoints.invitations) {
          const invitation = newSecret();
          const expiresAtMs = now + protocolDefaults.invitationTtlMs;
          await this.#vault.issueInvitation(await digest(invitation), expiresAtMs, now);
          return json({ invitation, expiresAtMs }, 201);
        }
        if (method === "GET" && pathname === endpoints.devices) return json({ devices: await this.#vault.listDevices() });
        if (method === "DELETE" && devicePath !== undefined) {
          if (!isId(devicePath)) throw new ProtocolError("invalid_input");
          await this.#vault.revokeDevice(devicePath, now);
          return empty();
        }
        throw new ProtocolError("not_found");
      }

      if (authority.kind !== "device") throw new ProtocolError("forbidden");
      if (method === "GET" && pathname === endpoints.changes) {
        const query = parsePageQuery(searchParams, "changes");
        this.#checkPageLimit(query.limit);
        const page = await this.#vault.changes(query, now);
        return "snapshotCursor" in page ? failure("cursor_expired", page) : json(page);
      }
      if (method === "GET" && pathname === endpoints.snapshot) {
        const query = parsePageQuery(searchParams, "snapshot");
        this.#checkPageLimit(query.limit);
        return json(await this.#vault.snapshot(query, now));
      }
      const versionFileId = pathname.match(/^\/v1\/vault\/files\/([^/]+)\/versions$/)?.[1];
      if (method === "GET" && versionFileId !== undefined) {
        if (!isId(versionFileId)) throw new ProtocolError("invalid_input");
        const query = parsePageQuery(searchParams, "versions");
        this.#checkPageLimit(query.limit);
        return json(await this.#vault.versions(versionFileId, query, now));
      }

      if (url.search !== "") throw new ProtocolError("invalid_input");
      if (pathname === endpoints.confirmKey && method === "POST") {
        const { proof, initialize } = parseConfirmKeyRequest(await readJson(request, enrollmentBodyLimit));
        await this.#vault.confirmDeviceKey(authority.deviceId, await digest(proof), initialize);
        return empty();
      }
      if (pathname === endpoints.limits && method === "GET") return json(this.#vault.limits);
      if (pathname === endpoints.commits && method === "POST") {
        if (!authority.keyConfirmed) throw new ProtocolError("key_unconfirmed");
        const commit = parseCommitRequest(await readJson(request, commitBodyLimit));
        const checksum = await digest(canonicalCommit(commit));
        const replay = await this.#vault.replayCommit(commit.operationId, checksum, this.#now());
        if (replay) return json(replay);
        if (commit.blobs.length !== 0) await this.#blobs.checkReady();
        return json(await this.#vault.commit(commit, checksum, this.#now()));
      }
      const blobId = pathname.match(/^\/v1\/vault\/blobs\/([^/]+)$/)?.[1];
      if (blobId !== undefined) {
        if (!isId(blobId)) throw new ProtocolError("invalid_input");
        if (method === "PUT") {
          if (!authority.keyConfirmed) throw new ProtocolError("key_unconfirmed");
          return await this.#stage(request, blobId);
        }
        if (method === "GET") {
          const object = await this.#vault.readBlob(blobId, now);
          const bytes = await this.#blobs.read(object.objectKey);
          if (bytes.byteLength !== object.ciphertextBytes || await digest(bytes) !== object.digest) {
            throw new ProtocolError("unavailable");
          }
          return new Response(bytes, { headers: { "content-type": "application/octet-stream", "cache-control": "no-store" } });
        }
      }
      throw new ProtocolError("not_found");
    } catch (error) {
      return failure(error instanceof ProtocolError ? error.code : "unavailable");
    }
  }

  #checkPageLimit(limit: number | undefined): void {
    if (limit !== undefined && limit > this.#vault.limits.maxPageSize) throw new ProtocolError("limit_exceeded");
  }

  async #stage(request: Request, id: string): Promise<Response> {
    requireMediaType(request, "application/octet-stream");
    const bytes = await readBody(request, this.#vault.limits.maxCiphertextChunkBytes);
    if (bytes.byteLength < protocolDefaults.authenticationTagBytes) throw new ProtocolError("invalid_input");
    await this.#blobs.checkReady();
    const checksum = await digest(bytes);
    this.#uploads.set(id, (this.#uploads.get(id) ?? 0) + 1);
    try {
      const staged = await this.#vault.beginStage({ id, objectKey: crypto.randomUUID(), ciphertextBytes: bytes.byteLength, digest: checksum }, this.#now());
      await this.#blobs.install(staged.objectKey, bytes);
      if (!staged.ready) await this.#vault.finishStage(staged);
      return empty();
    } finally {
      const remaining = (this.#uploads.get(id) ?? 1) - 1;
      if (remaining === 0) this.#uploads.delete(id);
      else this.#uploads.set(id, remaining);
    }
  }

  collectGarbage(): Promise<void> {
    if (this.#collection) return this.#collection;
    this.#collection = this.#collect().finally(() => { this.#collection = undefined; });
    return this.#collection;
  }

  async #collect(): Promise<void> {
    for (;;) {
      const claimed = await this.#vault.claimReclamation(this.#now(), [...this.#uploads.keys()]);
      if (claimed.length === 0) return;
      for (const object of claimed) {
        await this.#blobs.remove(object.objectKey);
        await this.#vault.finishReclamation(object);
      }
    }
  }
}
