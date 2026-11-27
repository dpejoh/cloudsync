import { endpoints } from "../protocol/v1.ts";
import type { CommitRequest, ErrorCode, ErrorResponse } from "../protocol/v1.ts";
import {
  isSecret, parseChangePage, parseCommitResponse, parseErrorResponse, parseLimits, parseRedeemResponse, parseSnapshotPage, parseVersionsPage,
} from "../protocol/validation.ts";
import { IntegrityError } from "./crypto.ts";

export class ApiError extends Error {
  readonly code: ErrorCode;
  readonly status: number;
  readonly retryAfterSeconds?: number;
  readonly snapshotCursor?: string;

  constructor(response: ErrorResponse, status: number) {
    super(response.error);
    this.name = "ApiError";
    this.code = response.error;
    this.status = status;
    if (response.retryAfterSeconds !== undefined) this.retryAfterSeconds = response.retryAfterSeconds;
    if (response.snapshotCursor !== undefined) this.snapshotCursor = response.snapshotCursor;
  }
}

export type VaultTransport = (request: Request) => Promise<Response>;

async function readBounded(response: Response, limit: number): Promise<Uint8Array<ArrayBuffer>> {
  if (response.body === null) throw new IntegrityError("Response body is missing");
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let length = 0;
  try {
    for (;;) {
      const next = await reader.read();
      if (next.done) break;
      length += next.value.length;
      if (length > limit) {
        void reader.cancel().catch(() => {});
        throw new IntegrityError("Response exceeded its permitted length");
      }
      chunks.push(next.value);
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.length;
  }
  return bytes;
}

async function readJson(response: Response, limit: number): Promise<unknown> {
  if (response.headers.get("content-type")?.split(";", 1)[0]?.trim().toLowerCase() !== "application/json") throw new IntegrityError("Invalid response media type");
  return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(await readBounded(response, limit))) as unknown;
}

function deadline(): AbortSignal {
  if (typeof AbortSignal.timeout === "function") return AbortSignal.timeout(30_000);
  const controller = new AbortController();
  setTimeout(() => controller.abort(), 30_000);
  return controller.signal;
}

async function errorResponse(response: Response): Promise<ApiError> {
  try {
    return new ApiError(parseErrorResponse(await readJson(response, 4096), response.status), response.status);
  } catch (cause) {
    throw new IntegrityError("Invalid response from vault service", cause);
  }
}

export async function redeemDevice(origin: string, invitation: string, transport: VaultTransport = (request) => fetch(request)) {
  const url = new URL(endpoints.redeem, origin);
  if (url.protocol !== "https:" || url.username || url.password || !isSecret(invitation)) throw new Error("Enter a valid HTTPS service and invitation");
  const response = await transport(new Request(url, { method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ invitation }), credentials: "omit", redirect: "error", signal: deadline() }));
  if (response.status !== 200) throw await errorResponse(response);
  try {
    return parseRedeemResponse(await readJson(response, 4096));
  } catch (cause) {
    throw new IntegrityError("Invalid enrollment response", cause);
  }
}

export class VaultApi {
  readonly #baseUrl: URL;
  readonly #credential: string;
  readonly #transport: VaultTransport;

  constructor(baseUrl: string, credential: string, transport: VaultTransport = (request) => fetch(request)) {
    this.#baseUrl = new URL(baseUrl);
    if (this.#baseUrl.protocol !== "https:" || this.#baseUrl.username || this.#baseUrl.password) throw new Error("Vault transport requires an HTTPS endpoint");
    this.#credential = credential;
    this.#transport = transport;
  }

  async #send(path: string, status: number, options: RequestInit = {}): Promise<Response> {
    const headers = new Headers(options.headers);
    headers.set("authorization", `Bearer ${this.#credential}`);
    const response = await this.#transport(new Request(new URL(path, this.#baseUrl), {
      ...options, headers, credentials: "omit", redirect: "error", signal: deadline(),
    }));
    if (response.status === status) return response;
    throw await errorResponse(response);
  }

  async #json<T>(path: string, parse: (value: unknown) => T, options?: RequestInit): Promise<T> {
    const response = await this.#send(path, 200, options);
    try {
      return parse(await readJson(response, 5 * 1024 * 1024));
    } catch (cause) {
      throw new IntegrityError("Invalid response from vault service", cause);
    }
  }

  limits() {
    return this.#json(endpoints.limits, parseLimits);
  }

  async confirmKey(proof: string, initialize: boolean): Promise<void> {
    await this.#send(endpoints.confirmKey, 204, { method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ proof, initialize }) });
  }

  changes(query: { afterRevision: number; limit?: number } | { cursor: string }) {
    const params = new URLSearchParams();
    if ("cursor" in query) params.set("cursor", query.cursor);
    else {
      params.set("afterRevision", String(query.afterRevision));
      if (query.limit !== undefined) params.set("limit", String(query.limit));
    }
    return this.#json(`${endpoints.changes}?${params}`, parseChangePage);
  }

  snapshot(cursor: string | null, limit?: number) {
    const params = new URLSearchParams();
    if (cursor !== null) params.set("cursor", cursor);
    if (limit !== undefined) params.set("limit", String(limit));
    return this.#json(`${endpoints.snapshot}?${params}`, parseSnapshotPage);
  }

  versions(fileId: string, cursor: string | null) {
    const params = new URLSearchParams();
    if (cursor !== null) params.set("cursor", cursor);
    return this.#json(`${endpoints.versions(fileId)}?${params}`, parseVersionsPage);
  }

  commit(mutation: CommitRequest) {
    return this.#json(endpoints.commits, parseCommitResponse, { method: "POST",
      headers: { "content-type": "application/json" }, body: JSON.stringify(mutation) });
  }

  async upload(id: string, bytes: Uint8Array<ArrayBuffer>): Promise<void> {
    await this.#send(endpoints.blob(id), 204, { method: "PUT", headers: { "content-type": "application/octet-stream" }, body: bytes });
  }

  async download(id: string, maxBytes: number): Promise<Uint8Array<ArrayBuffer>> {
    const response = await this.#send(endpoints.blob(id), 200);
    if (response.headers.get("content-type") !== "application/octet-stream") throw new IntegrityError("Invalid ciphertext response");
    return readBounded(response, maxBytes);
  }
}
