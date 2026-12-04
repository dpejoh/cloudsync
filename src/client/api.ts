import { endpoints } from "../protocol/v1.ts";
import type {
  AdminInviteRequest, AdminUpdateUserRequest, AuthCredentialRequest, AuthLoginRequest,
  AuthPasswordRequest, AuthRecoverRequest, AuthRecoveryKeyRequest, AuthSetupRequest,
  AuthTotpDisableRequest, CommitRequest, ErrorCode, ErrorResponse, UserSignupRequest,
} from "../protocol/v1.ts";
import {
  isId, isSecret, isUsername, normalizeUsername, parseAdminInviteResponse, parseAdminUserSummary,
  parseAdminUsersResponse, parseAuthLoginResponse, parseAuthParamsResponse, parseAuthRecoveryKeyResponse,
  parseAuthTotpBeginResponse, parseChangePage, parseCommitResponse, parseDevicesResponse,
  parseErrorResponse, parseInvitationResponse, parseLimits, parseRedeemResponse, parseServerInfoResponse,
  parseSnapshotPage, parseUserSignupResponse, parseVaultSummary, parseVaultsResponse, parseVersionsPage,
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

export async function redeemDevice(
  origin: string,
  invitation: string,
  transport: VaultTransport = (request) => fetch(request),
  deviceName?: string,
  username?: string,
) {
  const path = endpoints.forUser(username, endpoints.redeem);
  const url = new URL(path, origin);
  if (url.protocol !== "https:" || url.username || url.password || !isSecret(invitation)) throw new Error("Enter a valid HTTPS service and invitation");
  const trimmedName = deviceName?.trim();
  const payload = trimmedName ? { invitation, deviceName: trimmedName } : { invitation };
  const response = await transport(new Request(url, { method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify(payload), credentials: "omit", redirect: "error", signal: deadline() }));
  if (response.status !== 200) throw await errorResponse(response);
  try {
    return parseRedeemResponse(await readJson(response, 4096));
  } catch (cause) {
    throw new IntegrityError("Invalid enrollment response", cause);
  }
}

async function sendPublicJson<T>(
  origin: string,
  path: string,
  parse: (value: unknown) => T,
  options: RequestInit = {},
  transport: VaultTransport = (request) => fetch(request),
  expectedStatus = 200,
): Promise<T> {
  const url = new URL(path, origin);
  if (url.protocol !== "https:" || url.username || url.password) {
    throw new Error("Enter a valid HTTPS CloudSync service URL");
  }
  const response = await transport(new Request(url, {
    ...options,
    credentials: "omit",
    redirect: "error",
    signal: deadline(),
  }));
  if (response.status !== expectedStatus) throw await errorResponse(response);
  try {
    return parse(await readJson(response, 64 * 1024));
  } catch (cause) {
    throw new IntegrityError("Invalid response from vault service", cause);
  }
}

export function fetchServerInfo(origin: string, transport?: VaultTransport) {
  return sendPublicJson(origin, endpoints.serverInfo, parseServerInfoResponse, { method: "GET" }, transport);
}

export function signupUser(origin: string, request: UserSignupRequest, transport?: VaultTransport) {
  return sendPublicJson(origin, endpoints.userSignup, parseUserSignupResponse, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(request),
  }, transport, 201);
}

export function fetchAuthParams(origin: string, transport?: VaultTransport, username?: string) {
  return sendPublicJson(origin, endpoints.forUser(username, endpoints.authParams), parseAuthParamsResponse, { method: "GET" }, transport);
}

export function loginWithPassword(origin: string, request: AuthLoginRequest, transport?: VaultTransport, username?: string) {
  return sendPublicJson(origin, endpoints.forUser(username, endpoints.authLogin), parseAuthLoginResponse, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(request),
  }, transport);
}

export function fetchRecoveryKey(origin: string, request: AuthRecoveryKeyRequest, transport?: VaultTransport, username?: string) {
  return sendPublicJson(origin, endpoints.forUser(username, endpoints.authRecoveryKey), parseAuthRecoveryKeyResponse, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(request),
  }, transport);
}

export function recoverAccountPassword(origin: string, request: AuthRecoverRequest, transport?: VaultTransport, username?: string) {
  return sendPublicJson(origin, endpoints.forUser(username, endpoints.authRecover), parseRedeemResponse, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(request),
  }, transport);
}

export function listAccountDevices(origin: string, request: AuthCredentialRequest, transport?: VaultTransport, username?: string) {
  return sendPublicJson(origin, endpoints.forUser(username, endpoints.authDevices), parseDevicesResponse, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(request),
  }, transport);
}

export async function revokeAccountDevice(
  origin: string,
  deviceId: string,
  request: AuthCredentialRequest,
  transport: VaultTransport = (req) => fetch(req),
  username?: string,
): Promise<void> {
  if (!isId(deviceId)) throw new Error("Invalid device identity");
  const url = new URL(endpoints.forUser(username, endpoints.authDeviceRevoke(deviceId)), origin);
  if (url.protocol !== "https:" || url.username || url.password) {
    throw new Error("Enter a valid HTTPS CloudSync service URL");
  }
  const response = await transport(new Request(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(request),
    credentials: "omit",
    redirect: "error",
    signal: deadline(),
  }));
  if (response.status !== 204) throw await errorResponse(response);
}

export class VaultApi {
  readonly #baseUrl: URL;
  readonly #credential: string;
  readonly #transport: VaultTransport;
  readonly #vaultId: string | undefined;
  readonly #username: string | undefined;

  constructor(baseUrl: string, credential: string, transport: VaultTransport = (request) => fetch(request), vaultId?: string, username?: string) {
    this.#baseUrl = new URL(baseUrl);
    if (this.#baseUrl.protocol !== "https:" || this.#baseUrl.username || this.#baseUrl.password) throw new Error("Vault transport requires an HTTPS endpoint");
    if (vaultId !== undefined && !isId(vaultId)) throw new Error("Invalid vault identity");
    if (username !== undefined && !isUsername(normalizeUsername(username))) throw new Error("Invalid username");
    this.#credential = credential;
    this.#transport = transport;
    this.#vaultId = vaultId;
    this.#username = username === undefined ? undefined : normalizeUsername(username);
  }

  #route(path: string): string {
    return endpoints.forUser(this.#username, path);
  }

  #vaultRoute(suffix: string): string {
    return this.#route(endpoints.vaultEndpoint(this.#vaultId, suffix));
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

  async #json<T>(path: string, parse: (value: unknown) => T, options?: RequestInit, expectedStatus = 200): Promise<T> {
    const response = await this.#send(path, expectedStatus, options);
    try {
      return parse(await readJson(response, 5 * 1024 * 1024));
    } catch (cause) {
      throw new IntegrityError("Invalid response from vault service", cause);
    }
  }

  listVaults() {
    return this.#json(this.#route(endpoints.vaults), parseVaultsResponse);
  }

  createVault(encryptedName: string, vaultId?: string) {
    const body = vaultId === undefined ? { encryptedName } : { vaultId, encryptedName };
    return this.#json(this.#route(endpoints.vaults), parseVaultSummary, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    }, 201);
  }

  updateVaultName(vaultId: string, encryptedName: string) {
    return this.#json(this.#route(endpoints.vault(vaultId)), parseVaultSummary, {
      method: "PATCH",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ encryptedName }),
    });
  }

  issueInvitation() {
    return this.#json(this.#route(endpoints.invitations), parseInvitationResponse, { method: "POST" }, 201);
  }

  listDevices() {
    return this.#json(this.#route(endpoints.devices), parseDevicesResponse);
  }

  async revokeDevice(deviceId: string): Promise<void> {
    await this.#send(this.#route(endpoints.device(deviceId)), 204, { method: "DELETE" });
  }

  createUserInvite(request: AdminInviteRequest = {}) {
    return this.#json(endpoints.adminInvites, parseAdminInviteResponse, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(request),
    }, 201);
  }

  listUsers() {
    return this.#json(endpoints.adminUsers, parseAdminUsersResponse);
  }

  updateUser(username: string, request: AdminUpdateUserRequest) {
    return this.#json(endpoints.adminUser(normalizeUsername(username)), parseAdminUserSummary, {
      method: "PATCH",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(request),
    });
  }

  claimUsername(username: string) {
    return this.#json(endpoints.adminClaimUsername, parseAdminUserSummary, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ username: normalizeUsername(username) }),
    });
  }

  async setupAccount(request: AuthSetupRequest): Promise<void> {
    await this.#send(this.#route(endpoints.authSetup), 204, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(request),
    });
  }

  async updateAccountPassword(request: AuthPasswordRequest): Promise<void> {
    await this.#send(this.#route(endpoints.authPassword), 204, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(request),
    });
  }

  beginTotp() {
    return this.#json(this.#route(endpoints.authTotpBegin), parseAuthTotpBeginResponse, { method: "POST" });
  }

  async confirmTotp(code: string): Promise<void> {
    await this.#send(this.#route(endpoints.authTotpConfirm), 204, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ code }),
    });
  }

  async disableTotp(request: AuthTotpDisableRequest): Promise<void> {
    await this.#send(this.#route(endpoints.authTotpDisable), 204, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(request),
    });
  }

  limits() {
    return this.#json(this.#vaultRoute("/limits"), parseLimits);
  }

  async confirmKey(proof: string, initialize: boolean): Promise<void> {
    await this.#send(this.#vaultRoute("/confirm-key"), 204, { method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ proof, initialize }) });
  }

  changes(query: { afterRevision: number; limit?: number } | { cursor: string }) {
    const params = new URLSearchParams();
    if ("cursor" in query) params.set("cursor", query.cursor);
    else {
      params.set("afterRevision", String(query.afterRevision));
      if (query.limit !== undefined) params.set("limit", String(query.limit));
    }
    return this.#json(`${this.#vaultRoute("/changes")}?${params}`, parseChangePage);
  }

  snapshot(cursor: string | null, limit?: number) {
    const params = new URLSearchParams();
    if (cursor !== null) params.set("cursor", cursor);
    if (limit !== undefined) params.set("limit", String(limit));
    return this.#json(`${this.#vaultRoute("/snapshot")}?${params}`, parseSnapshotPage);
  }

  versions(fileId: string, cursor: string | null) {
    const params = new URLSearchParams();
    if (cursor !== null) params.set("cursor", cursor);
    return this.#json(`${this.#vaultRoute(`/files/${fileId}/versions`)}?${params}`, parseVersionsPage);
  }

  commit(mutation: CommitRequest) {
    return this.#json(this.#vaultRoute("/commits"), parseCommitResponse, { method: "POST",
      headers: { "content-type": "application/json" }, body: JSON.stringify(mutation) });
  }

  async upload(id: string, bytes: Uint8Array<ArrayBuffer>): Promise<void> {
    await this.#send(this.#vaultRoute(`/blobs/${id}`), 204, { method: "PUT", headers: { "content-type": "application/octet-stream" }, body: bytes });
  }

  async download(id: string, maxBytes: number): Promise<Uint8Array<ArrayBuffer>> {
    const response = await this.#send(this.#vaultRoute(`/blobs/${id}`), 200);
    if (response.headers.get("content-type") !== "application/octet-stream") throw new IntegrityError("Invalid ciphertext response");
    return readBounded(response, maxBytes);
  }
}
