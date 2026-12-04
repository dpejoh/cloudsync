import { endpoints, errorStatus, protocolDefaults } from "../protocol/v1.ts";
import type {
  AdminUpdateUserRequest, AdminUserSummary, AuthParamsResponse,
  ErrorCode, ErrorResponse, UserSignupRequest, UserSignupResponse, VaultSummary,
} from "../protocol/v1.ts";
import { formatOtpAuthUri, generateTotpSecret, verifyTotpCode } from "../protocol/totp.ts";
import {
  ProtocolError, canonicalCommit, defaultUserInviteHours, isId, isSecret, isUsername,
  normalizeUsername, parseAdminClaimUsernameRequest, parseAdminInviteRequest, parseAdminLoginRequest,
  parseAdminSetupRequest, parseAdminUpdateConfigRequest, parseAdminUpdateUserRequest,
  parseAuthCredentialRequest, parseAuthLoginRequest, parseAuthPasswordRequest, parseAuthRecoverRequest,
  parseAuthRecoveryKeyRequest, parseAuthSetupRequest, parseAuthTotpConfirmRequest, parseAuthTotpDisableRequest,
  parseCommitRequest, parseConfirmKeyRequest, parseCreateVaultRequest, parsePageQuery, parseRedeemRequest,
  parseUpdateVaultRequest, parseUserSignupRequest,
} from "../protocol/validation.ts";
import { digest, hashAdminPassword, newSecret, verifyAdminPassword } from "./crypto.ts";
import type { AccountRecord, Authority, BlobStore, VaultStore } from "./stores.ts";

const commitBodyLimit = 64 * 1024;
const enrollmentBodyLimit = 1024;
const authBodyLimit = 8 * 1024;

function equalVerifier(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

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
    return JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(bytes)) as unknown;
  } catch {
    throw new ProtocolError("invalid_input");
  }
}

export async function fakeAuthParams(secretSeed: string, username: string): Promise<AuthParamsResponse> {
  const bytes = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`fake-auth:${secretSeed}:${username}`)));
  const hex = (start: number, end: number) => Array.from(bytes.subarray(start, end), (b) => b.toString(16).padStart(2, "0")).join("");
  // Build deterministic v4-shaped UUID matching isId()
  const v4Byte = ((bytes[6]! & 0x0f) | 0x40).toString(16).padStart(2, "0");
  const varByte = ((bytes[8]! & 0x3f) | 0x80).toString(16).padStart(2, "0");
  const vaultId = `${hex(0, 4)}-${hex(4, 6)}-${v4Byte}${hex(7, 8)}-${varByte}${hex(9, 10)}-${hex(10, 16)}`;
  const b64u = (slice: Uint8Array) => btoa(String.fromCharCode(...slice)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
  const authSalt = b64u(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`fake-salt-1:${secretSeed}:${username}`))).subarray(0, 16));
  const recoverySalt = b64u(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`fake-salt-2:${secretSeed}:${username}`))).subarray(0, 16));
  return { configured: true, vaultId, totpRequired: false, authSalt, recoverySalt };
}

export interface CommitNotification {
  deviceId: string;
  revision: number;
  generation: string;
}

export interface VaultRegistryHooks {
  listVaults(): Promise<VaultSummary[]>;
  createVault(encryptedName: string, vaultId?: string): Promise<VaultSummary>;
  updateVaultName(vaultId: string, encryptedName: string): Promise<VaultSummary>;
}

export interface AdminUserHooks {
  listUsers(): Promise<AdminUserSummary[]>;
  updateUser(username: string, patch: AdminUpdateUserRequest, now: number): Promise<AdminUserSummary>;
  claimPrimaryUsername(username: string, now: number): Promise<AdminUserSummary>;
  signupUser(request: UserSignupRequest, quotaBytes: number, now: number): Promise<UserSignupResponse>;
}

export interface ServiceOptions {
  vault: VaultStore;
  blobs: BlobStore;
  now?: () => number;
  requestsPerMinute?: number;
  enrollmentRequestsPerMinute?: number;
  onCommit?: (event: CommitNotification) => void;
  onRevoke?: (deviceId: string) => void;
  registry?: VaultRegistryHooks;
  users?: AdminUserHooks;
  setupToken?: string;
  authenticateExternal?: (verifier: string) => Promise<Authority | null>;
}

const adminSessionTtlMs = 12 * 60 * 60 * 1000;

export class ProtocolService {
  readonly #vault: VaultStore;
  readonly #blobs: BlobStore;
  readonly #now: () => number;
  readonly #requestsPerMinute: number;
  readonly #enrollmentRequestsPerMinute: number;
  readonly #onCommit: ((event: CommitNotification) => void) | undefined;
  readonly #onRevoke: ((deviceId: string) => void) | undefined;
  readonly #registry: VaultRegistryHooks | undefined;
  readonly #users: AdminUserHooks | undefined;
  readonly #setupToken: string | undefined;
  readonly #authenticateExternal: ((verifier: string) => Promise<Authority | null>) | undefined;
  readonly #uploads = new Map<string, number>();
  #collection: Promise<void> | undefined;

  constructor(options: ServiceOptions) {
    this.#vault = options.vault;
    this.#blobs = options.blobs;
    this.#now = options.now ?? Date.now;
    this.#requestsPerMinute = options.requestsPerMinute ?? 3_000;
    this.#enrollmentRequestsPerMinute = options.enrollmentRequestsPerMinute ?? 30;
    this.#onCommit = options.onCommit;
    this.#onRevoke = options.onRevoke;
    this.#registry = options.registry;
    this.#users = options.users;
    this.#setupToken = options.setupToken?.trim() || undefined;
    this.#authenticateExternal = options.authenticateExternal;
  }

  async checkReady(): Promise<void> {
    await Promise.all([this.#vault.checkReady(), this.#blobs.checkReady()]);
  }

  async #resolveAuthority(verifier: string): Promise<Authority | null> {
    if (this.#authenticateExternal) {
      const external = await this.#authenticateExternal(verifier);
      if (!external) return null;
      if (external.kind === "owner") return external;
      const confirmed = this.#vault.isDeviceKeyConfirmed ? await this.#vault.isDeviceKeyConfirmed(external.deviceId) : false;
      return { kind: "device", deviceId: external.deviceId, keyConfirmed: confirmed };
    }
    return this.#vault.authenticate(verifier);
  }

  async authenticateWakeDevice(credential: unknown): Promise<{ deviceId: string; revision: number; generation: string } | null> {
    if (!isSecret(credential)) return null;
    try {
      if (await this.#vault.isTenantDisabled?.()) return null;
      const authority = await this.#resolveAuthority(await digest(credential));
      if (!authority || authority.kind !== "device" || !authority.keyConfirmed) return null;
      if (this.#vault.headRevision) {
        const head = await this.#vault.headRevision();
        return { deviceId: authority.deviceId, revision: head.revision, generation: head.generation };
      }
      const page = await this.#vault.changes({ afterRevision: 0, limit: 1 }, this.#now());
      if ("snapshotCursor" in page) {
        const snap = await this.#vault.snapshot({ cursor: page.snapshotCursor, limit: 1 }, this.#now());
        return { deviceId: authority.deviceId, revision: snap.revision, generation: snap.generation };
      }
      return { deviceId: authority.deviceId, revision: page.upperRevision, generation: page.generation };
    } catch {
      return null;
    }
  }

  async #authority(request: Request): Promise<Authority> {
    const authorization = request.headers.get("authorization");
    const credential = authorization?.match(/^Bearer ([A-Za-z0-9_-]+)$/i)?.[1];
    if (!isSecret(credential)) throw new ProtocolError("unauthenticated");
    const authority = await this.#resolveAuthority(await digest(credential));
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
        if (await this.#vault.isTenantDisabled?.()) throw new ProtocolError("forbidden");
        const retry = await this.#vault.recordRequest(`enrollment:${clientAddress}`, now, this.#enrollmentRequestsPerMinute);
        if (retry !== null) return failure("throttled", { retryAfterSeconds: retry });
        if (url.search !== "") throw new ProtocolError("invalid_input");
        const { invitation, deviceName } = parseRedeemRequest(await readJson(request, enrollmentBodyLimit));
        const deviceId = crypto.randomUUID();
        const deviceCredential = newSecret();
        const identity = await this.#vault.redeemInvitation(await digest(invitation), deviceId, await digest(deviceCredential), this.#now(), deviceName);
        return json({ ...identity, deviceId, deviceCredential });
      }

      if (pathname === endpoints.serverInfo && method === "GET") {
        if (!this.#users || !this.#vault.getServerConfig) throw new ProtocolError("not_found");
        if (url.search !== "") throw new ProtocolError("invalid_input");
        const cfg = await this.#vault.getServerConfig();
        return json({
          adminConfigured: cfg.adminHash !== null,
          setupTokenRequired: this.#setupToken !== undefined,
          registrationMode: cfg.registrationMode,
          defaultQuotaBytes: cfg.defaultQuotaBytes,
        });
      }

      if (pathname === endpoints.adminSetup && method === "POST") {
        if (!this.#users || !this.#vault.getServerConfig || !this.#vault.setupAdmin || !this.#vault.createAdminSession) {
          throw new ProtocolError("not_found");
        }
        if (url.search !== "") throw new ProtocolError("invalid_input");
        const retry = await this.#vault.recordRequest(`enrollment:${clientAddress}`, now, this.#enrollmentRequestsPerMinute);
        if (retry !== null) return failure("throttled", { retryAfterSeconds: retry });
        const req = parseAdminSetupRequest(await readJson(request, authBodyLimit));
        const existing = await this.#vault.getServerConfig();
        if (existing.adminHash !== null) throw new ProtocolError("forbidden");
        if (this.#setupToken !== undefined && (!req.setupToken || !equalVerifier(req.setupToken, this.#setupToken))) {
          throw new ProtocolError("forbidden");
        }
        const { salt, hash } = await hashAdminPassword(req.password);
        const saved = await this.#vault.setupAdmin({
          username: req.username,
          salt,
          hash,
          registrationMode: req.registrationMode ?? existing.registrationMode,
          defaultQuotaBytes: req.defaultQuotaBytes ?? existing.defaultQuotaBytes,
          maxUsers: req.maxUsers !== undefined ? req.maxUsers : existing.maxUsers,
          now,
        });
        const token = newSecret();
        const expiresAtMs = now + adminSessionTtlMs;
        await this.#vault.createAdminSession(await digest(token), expiresAtMs, now);
        return json({ token, username: saved.adminUsername ?? req.username, expiresAtMs }, 201);
      }

      if (pathname === endpoints.adminLogin && method === "POST") {
        if (!this.#users || !this.#vault.getServerConfig || !this.#vault.createAdminSession) {
          throw new ProtocolError("not_found");
        }
        if (url.search !== "") throw new ProtocolError("invalid_input");
        const retry = await this.#vault.recordRequest(`enrollment:${clientAddress}`, now, this.#enrollmentRequestsPerMinute);
        if (retry !== null) return failure("throttled", { retryAfterSeconds: retry });
        const req = parseAdminLoginRequest(await readJson(request, authBodyLimit));
        const cfg = await this.#vault.getServerConfig();
        if (!cfg.adminUsername || !cfg.adminSalt || !cfg.adminHash || cfg.adminUsername !== req.username) {
          throw new ProtocolError("unauthenticated");
        }
        if (!await verifyAdminPassword(req.password, cfg.adminSalt, cfg.adminHash)) {
          throw new ProtocolError("unauthenticated");
        }
        const token = newSecret();
        const expiresAtMs = now + adminSessionTtlMs;
        await this.#vault.createAdminSession(await digest(token), expiresAtMs, now);
        return json({ token, username: cfg.adminUsername, expiresAtMs });
      }

      if (pathname === endpoints.userSignup && method === "POST") {
        if (!this.#users || !this.#vault.getServerConfig || !this.#vault.getUserByUsername || !this.#vault.listUsers || !this.#vault.consumeUserInvite) {
          throw new ProtocolError("not_found");
        }
        if (url.search !== "") throw new ProtocolError("invalid_input");
        const retry = await this.#vault.recordRequest(`enrollment:${clientAddress}`, now, this.#enrollmentRequestsPerMinute);
        if (retry !== null) return failure("throttled", { retryAfterSeconds: retry });
        const signup = parseUserSignupRequest(await readJson(request, authBodyLimit));
        const cfg = await this.#vault.getServerConfig();
        if (cfg.registrationMode === "closed") throw new ProtocolError("forbidden");
        if (await this.#vault.getUserByUsername(signup.username) !== null) throw new ProtocolError("name_conflict");
        if (cfg.maxUsers !== null && (await this.#vault.listUsers()).length >= cfg.maxUsers) {
          throw new ProtocolError("limit_exceeded");
        }
        let quotaBytes = cfg.defaultQuotaBytes;
        if (cfg.registrationMode === "invite") {
          if (!signup.inviteCode) throw new ProtocolError("invitation_invalid");
          ({ quotaBytes } = await this.#vault.consumeUserInvite(await digest(signup.inviteCode), now));
        } else if (signup.inviteCode) {
          ({ quotaBytes } = await this.#vault.consumeUserInvite(await digest(signup.inviteCode), now));
        }
        return json(await this.#users.signupUser(signup, quotaBytes, now), 201);
      }

      if (pathname.startsWith("/v1/auth/")) {
        return await this.#handleAuth(request, url, clientAddress, now);
      }

      if (pathname.startsWith("/v1/admin/")) {
        if (!this.#users) throw new ProtocolError("not_found");
        if (url.search !== "") throw new ProtocolError("invalid_input");
        const authorization = request.headers.get("authorization");
        const bearer = authorization?.match(/^Bearer ([A-Za-z0-9_-]+)$/i)?.[1];
        if (!isSecret(bearer)) throw new ProtocolError("unauthenticated");
        const tokenHash = await digest(bearer);
        const isSession = Boolean(this.#vault.verifyAdminSession && await this.#vault.verifyAdminSession(tokenHash, now));
        if (!isSession) {
          const auth = await this.#resolveAuthority(tokenHash);
          if (!auth) throw new ProtocolError("unauthenticated");
          if (auth.kind !== "owner") throw new ProtocolError("forbidden");
        }
        const retry = await this.#vault.recordRequest("owner", now, this.#requestsPerMinute);
        if (retry !== null) return failure("throttled", { retryAfterSeconds: retry });

        if (pathname === endpoints.adminLogout && method === "POST") {
          if (isSession) await this.#vault.deleteAdminSession?.(tokenHash);
          return empty();
        }
        if (pathname === endpoints.adminConfig) {
          if (!this.#vault.getServerConfig || !this.#vault.updateServerConfig) throw new ProtocolError("not_found");
          if (method === "GET") {
            const cfg = await this.#vault.getServerConfig();
            return json({
              adminConfigured: cfg.adminHash !== null,
              adminUsername: cfg.adminUsername,
              registrationMode: cfg.registrationMode,
              defaultQuotaBytes: cfg.defaultQuotaBytes,
              maxUsers: cfg.maxUsers,
            });
          }
          if (method === "PATCH") {
            const patch = parseAdminUpdateConfigRequest(await readJson(request, authBodyLimit));
            const passwordPatch = patch.newPassword ? await hashAdminPassword(patch.newPassword) : undefined;
            const cfg = await this.#vault.updateServerConfig({
              ...(patch.registrationMode !== undefined ? { registrationMode: patch.registrationMode } : {}),
              ...(patch.defaultQuotaBytes !== undefined ? { defaultQuotaBytes: patch.defaultQuotaBytes } : {}),
              ...(patch.maxUsers !== undefined ? { maxUsers: patch.maxUsers } : {}),
              ...(passwordPatch ? { adminSalt: passwordPatch.salt, adminHash: passwordPatch.hash } : {}),
            });
            return json({
              adminConfigured: cfg.adminHash !== null,
              adminUsername: cfg.adminUsername,
              registrationMode: cfg.registrationMode,
              defaultQuotaBytes: cfg.defaultQuotaBytes,
              maxUsers: cfg.maxUsers,
            });
          }
          throw new ProtocolError("not_found");
        }
        if (pathname === endpoints.adminInvites) {
          if (method === "GET") {
            if (!this.#vault.listUserInvites) throw new ProtocolError("not_found");
            const invites = (await this.#vault.listUserInvites(now)).map(({ inviteId, quotaBytes, expiresAtMs, createdAtMs }) => ({
              inviteId, quotaBytes, expiresAtMs, createdAtMs,
            }));
            return json({ invites });
          }
          if (method === "POST") {
            if (!this.#vault.issueUserInvite || !this.#vault.getServerConfig) throw new ProtocolError("not_found");
            const raw = await readBody(request, authBodyLimit);
            const parsed = raw.byteLength === 0
              ? {}
              : (() => {
                  requireMediaType(request, "application/json");
                  try { return JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(raw)) as unknown; }
                  catch { throw new ProtocolError("invalid_input"); }
                })();
            const req = parseAdminInviteRequest(parsed);
            const cfg = await this.#vault.getServerConfig();
            const quotaBytes = req.quotaBytes ?? cfg.defaultQuotaBytes;
            const expiresAtMs = now + (req.expiresInHours ?? defaultUserInviteHours) * 3_600_000;
            const inviteId = crypto.randomUUID();
            const inviteCode = newSecret();
            await this.#vault.issueUserInvite(inviteId, await digest(inviteCode), quotaBytes, expiresAtMs, now);
            return json({ inviteId, inviteCode, quotaBytes, expiresAtMs }, 201);
          }
          throw new ProtocolError("not_found");
        }
        const inviteIdParam = pathname.match(/^\/v1\/admin\/invites\/([^/]+)$/)?.[1];
        if (inviteIdParam !== undefined && method === "DELETE") {
          if (!this.#vault.revokeUserInvite) throw new ProtocolError("not_found");
          const revoked = await this.#vault.revokeUserInvite(decodeURIComponent(inviteIdParam));
          if (!revoked) throw new ProtocolError("not_found");
          return empty();
        }
        if (pathname === endpoints.adminUsers && method === "GET") {
          return json({ users: await this.#users.listUsers() });
        }
        if (pathname === endpoints.adminClaimUsername && method === "POST") {
          const req = parseAdminClaimUsernameRequest(await readJson(request, authBodyLimit));
          return json(await this.#users.claimPrimaryUsername(req.username, now));
        }
        const adminUsername = pathname.match(/^\/v1\/admin\/users\/([^/]+)$/)?.[1];
        if (adminUsername !== undefined && method === "PATCH") {
          const decoded = normalizeUsername(decodeURIComponent(adminUsername));
          if (!isUsername(decoded)) throw new ProtocolError("invalid_input");
          const patch = parseAdminUpdateUserRequest(await readJson(request, authBodyLimit));
          return json(await this.#users.updateUser(decoded, patch, now));
        }
        throw new ProtocolError("not_found");
      }

      const authority = await this.#authority(request);
      const bucket = authority.kind === "owner" ? "owner" : `device:${authority.deviceId}`;
      const retry = await this.#vault.recordRequest(bucket, now, this.#requestsPerMinute);
      if (retry !== null) return failure("throttled", { retryAfterSeconds: retry });

      if (authority.kind !== "owner" && await this.#vault.isTenantDisabled?.()) {
        throw new ProtocolError("forbidden");
      }

      if (pathname === endpoints.vaults) {
        if (url.search !== "") throw new ProtocolError("invalid_input");
        if (method === "GET") {
          if (this.#registry) return json({ vaults: await this.#registry.listVaults() });
          if (this.#vault.vaultSummary) return json({ vaults: [await this.#vault.vaultSummary()] });
          throw new ProtocolError("not_found");
        }
        if (method === "POST") {
          const { encryptedName, vaultId } = parseCreateVaultRequest(await readJson(request, enrollmentBodyLimit * 4));
          if (!this.#registry) throw new ProtocolError("not_found");
          return json(await this.#registry.createVault(encryptedName, vaultId), 201);
        }
        throw new ProtocolError("not_found");
      }

      const vaultMetaId = pathname.match(/^\/v1\/vaults\/([^/]+)$/)?.[1];
      if (vaultMetaId !== undefined && method === "PATCH") {
        if (!isId(vaultMetaId) || url.search !== "") throw new ProtocolError("invalid_input");
        const { encryptedName } = parseUpdateVaultRequest(await readJson(request, enrollmentBodyLimit * 4));
        if (this.#registry) return json(await this.#registry.updateVaultName(vaultMetaId, encryptedName));
        if (this.#vault.setEncryptedName && this.#vault.vaultSummary) {
          const current = await this.#vault.vaultSummary();
          if (current.vaultId !== vaultMetaId) throw new ProtocolError("not_found");
          return json(await this.#vault.setEncryptedName(encryptedName));
        }
        throw new ProtocolError("not_found");
      }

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
          this.#onRevoke?.(devicePath);
          return empty();
        }
        throw new ProtocolError("not_found");
      }

      if (authority.kind !== "device") throw new ProtocolError("forbidden");
      if (method === "GET" && pathname === endpoints.changes) {
        const query = parsePageQuery(searchParams, "changes");
        this.#checkPageLimit(query.limit);
        const page = await this.#vault.changes(query, now);
        if (authority.keyConfirmed && query.afterRevision !== undefined) await this.#vault.recordCheckpointHint?.(authority.deviceId, query.afterRevision);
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
        await this.#vault.confirmDeviceKey(authority.deviceId, await digest(proof), initialize, this.#authenticateExternal !== undefined);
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
        const committed = await this.#vault.commit(commit, checksum, this.#now());
        this.#onCommit?.({
          deviceId: authority.deviceId,
          revision: committed.version.revision,
          generation: committed.generation,
        });
        return json(committed);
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
          if (this.#blobs.readStream) {
            const stream = await this.#blobs.readStream(object.objectKey, object.ciphertextBytes);
            if (stream !== null) {
              return new Response(stream, {
                headers: {
                  "content-type": "application/octet-stream",
                  "content-length": String(object.ciphertextBytes),
                  "cache-control": "no-store",
                },
              });
            }
          }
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

  async #verifyAccountTotp(account: AccountRecord, code: string | undefined, now: number): Promise<void> {
    if (!account.totpEnabled) return;
    if (!code) throw new ProtocolError("totp_required");
    if (!account.totpSecret) throw new ProtocolError("unavailable");
    const check = await verifyTotpCode(account.totpSecret, code, now, account.totpLastStep);
    if (!check.valid) throw new ProtocolError("totp_invalid");
    await this.#vault.recordTotpStep?.(check.step);
  }

  async #handleAuth(request: Request, url: URL, clientAddress: string, now: number): Promise<Response> {
    const { pathname } = url;
    const method = request.method;
    if (url.search !== "") throw new ProtocolError("invalid_input");
    if (await this.#vault.isTenantDisabled?.()) throw new ProtocolError("forbidden");
    if (!this.#vault.getAccount || !this.#vault.saveAccount || !this.#vault.enrollDirectDevice || !this.#vault.vaultSummary) {
      throw new ProtocolError("not_found");
    }

    // Unauthenticated (rate-limited) endpoints
    if (pathname === endpoints.authParams && method === "GET") {
      const retry = await this.#vault.recordRequest(`enrollment:${clientAddress}`, now, this.#enrollmentRequestsPerMinute);
      if (retry !== null) return failure("throttled", { retryAfterSeconds: retry });
      const summary = await this.#vault.vaultSummary();
      const account = await this.#vault.getAccount();
      if (!account) {
        return json({ configured: false, vaultId: summary.vaultId, totpRequired: false });
      }
      return json({
        configured: true,
        vaultId: summary.vaultId,
        totpRequired: account.totpEnabled,
        authSalt: account.authSalt,
        recoverySalt: account.recoverySalt,
      });
    }

    if (pathname === endpoints.authLogin && method === "POST") {
      const retry = await this.#vault.recordRequest(`enrollment:${clientAddress}`, now, this.#enrollmentRequestsPerMinute);
      if (retry !== null) return failure("throttled", { retryAfterSeconds: retry });
      const account = await this.#vault.getAccount();
      if (!account) throw new ProtocolError("not_found");
      const { authSecret, totpCode, deviceName } = parseAuthLoginRequest(await readJson(request, authBodyLimit));
      if (!equalVerifier(await digest(authSecret), account.authVerifier)) throw new ProtocolError("unauthenticated");
      await this.#verifyAccountTotp(account, totpCode, now);
      const deviceId = crypto.randomUUID();
      const deviceCredential = newSecret();
      const identity = await this.#vault.enrollDirectDevice(deviceId, await digest(deviceCredential), now, deviceName);
      return json({ ...identity, deviceId, deviceCredential, wrappedMasterKey: account.wrappedMasterKey });
    }

    if (pathname === endpoints.authRecoveryKey && method === "POST") {
      const retry = await this.#vault.recordRequest(`enrollment:${clientAddress}`, now, this.#enrollmentRequestsPerMinute);
      if (retry !== null) return failure("throttled", { retryAfterSeconds: retry });
      const account = await this.#vault.getAccount();
      if (!account) throw new ProtocolError("not_found");
      const { recoveryAuthSecret, totpCode } = parseAuthRecoveryKeyRequest(await readJson(request, authBodyLimit));
      if (!equalVerifier(await digest(recoveryAuthSecret), account.recoveryVerifier)) throw new ProtocolError("unauthenticated");
      await this.#verifyAccountTotp(account, totpCode, now);
      const summary = await this.#vault.vaultSummary();
      return json({ vaultId: summary.vaultId, recoveryWrappedKey: account.recoveryWrappedKey });
    }

    if (pathname === endpoints.authRecover && method === "POST") {
      const retry = await this.#vault.recordRequest(`enrollment:${clientAddress}`, now, this.#enrollmentRequestsPerMinute);
      if (retry !== null) return failure("throttled", { retryAfterSeconds: retry });
      const account = await this.#vault.getAccount();
      if (!account) throw new ProtocolError("not_found");
      const req = parseAuthRecoverRequest(await readJson(request, authBodyLimit));
      if (!equalVerifier(await digest(req.recoveryAuthSecret), account.recoveryVerifier)) throw new ProtocolError("unauthenticated");
      await this.#verifyAccountTotp(account, req.totpCode, now);
      await this.#vault.saveAccount({
        ...account,
        authSalt: req.authSalt,
        authVerifier: await digest(req.authSecret),
        wrappedMasterKey: req.wrappedMasterKey,
        updatedAtMs: now,
      });
      const deviceId = crypto.randomUUID();
      const deviceCredential = newSecret();
      const identity = await this.#vault.enrollDirectDevice(deviceId, await digest(deviceCredential), now, req.deviceName);
      return json({ ...identity, deviceId, deviceCredential });
    }

    if (pathname === endpoints.authDevices && method === "POST") {
      const retry = await this.#vault.recordRequest(`enrollment:${clientAddress}`, now, this.#enrollmentRequestsPerMinute);
      if (retry !== null) return failure("throttled", { retryAfterSeconds: retry });
      const account = await this.#vault.getAccount();
      if (!account) throw new ProtocolError("not_found");
      const { authSecret, totpCode } = parseAuthCredentialRequest(await readJson(request, authBodyLimit));
      if (!equalVerifier(await digest(authSecret), account.authVerifier)) throw new ProtocolError("unauthenticated");
      await this.#verifyAccountTotp(account, totpCode, now);
      return json({ devices: await this.#vault.listDevices() });
    }

    const revokeId = pathname.match(/^\/v1\/auth\/devices\/([^/]+)\/revoke$/)?.[1];
    if (revokeId !== undefined && method === "POST") {
      if (!isId(revokeId)) throw new ProtocolError("invalid_input");
      const retry = await this.#vault.recordRequest(`enrollment:${clientAddress}`, now, this.#enrollmentRequestsPerMinute);
      if (retry !== null) return failure("throttled", { retryAfterSeconds: retry });
      const account = await this.#vault.getAccount();
      if (!account) throw new ProtocolError("not_found");
      const { authSecret, totpCode } = parseAuthCredentialRequest(await readJson(request, authBodyLimit));
      if (!equalVerifier(await digest(authSecret), account.authVerifier)) throw new ProtocolError("unauthenticated");
      await this.#verifyAccountTotp(account, totpCode, now);
      await this.#vault.revokeDevice(revokeId, now);
      this.#onRevoke?.(revokeId);
      return empty();
    }

    // Authenticated endpoints (require owner OR confirmed device)
    const authority = await this.#authority(request);
    const bucket = authority.kind === "owner" ? "owner" : `device:${authority.deviceId}`;
    const retry = await this.#vault.recordRequest(bucket, now, this.#requestsPerMinute);
    if (retry !== null) return failure("throttled", { retryAfterSeconds: retry });
    if (authority.kind === "device" && !authority.keyConfirmed) throw new ProtocolError("key_unconfirmed");

    if (pathname === endpoints.authSetup && method === "POST") {
      if (await this.#vault.getAccount()) throw new ProtocolError("name_conflict");
      const req = parseAuthSetupRequest(await readJson(request, authBodyLimit));
      await this.#vault.saveAccount({
        authSalt: req.authSalt,
        authVerifier: await digest(req.authSecret),
        wrappedMasterKey: req.wrappedMasterKey,
        recoverySalt: req.recoverySalt,
        recoveryVerifier: await digest(req.recoveryAuthSecret),
        recoveryWrappedKey: req.recoveryWrappedKey,
        totpSecret: null,
        totpPendingSecret: null,
        totpEnabled: false,
        totpLastStep: 0,
        updatedAtMs: now,
      });
      return empty();
    }

    if (pathname === endpoints.authPassword && method === "POST") {
      const account = await this.#vault.getAccount();
      if (!account) throw new ProtocolError("not_found");
      const req = parseAuthPasswordRequest(await readJson(request, authBodyLimit));
      await this.#verifyAccountTotp(account, req.totpCode, now);
      await this.#vault.saveAccount({
        ...account,
        authSalt: req.authSalt,
        authVerifier: await digest(req.authSecret),
        wrappedMasterKey: req.wrappedMasterKey,
        ...(req.recoverySalt && req.recoveryAuthSecret && req.recoveryWrappedKey ? {
          recoverySalt: req.recoverySalt,
          recoveryVerifier: await digest(req.recoveryAuthSecret),
          recoveryWrappedKey: req.recoveryWrappedKey,
        } : {}),
        updatedAtMs: now,
      });
      return empty();
    }

    if (pathname === endpoints.authTotpBegin && method === "POST") {
      const account = await this.#vault.getAccount();
      if (!account) throw new ProtocolError("not_found");
      const secret = generateTotpSecret();
      await this.#vault.setTotpPending?.(secret, now);
      const summary = await this.#vault.vaultSummary();
      return json({ secret, uri: formatOtpAuthUri(secret, `Vault-${summary.vaultId.slice(0, 8)}`) });
    }

    if (pathname === endpoints.authTotpConfirm && method === "POST") {
      const account = await this.#vault.getAccount();
      if (!account || !account.totpPendingSecret) throw new ProtocolError("not_found");
      const { code } = parseAuthTotpConfirmRequest(await readJson(request, authBodyLimit));
      const check = await verifyTotpCode(account.totpPendingSecret, code, now, 0);
      if (!check.valid) throw new ProtocolError("totp_invalid");
      await this.#vault.enableTotp?.(account.totpPendingSecret, check.step, now);
      return empty();
    }

    if (pathname === endpoints.authTotpDisable && method === "POST") {
      const account = await this.#vault.getAccount();
      if (!account || !account.totpEnabled || !account.totpSecret) throw new ProtocolError("not_found");
      const { authSecret, totpCode } = parseAuthTotpDisableRequest(await readJson(request, authBodyLimit));
      if (!equalVerifier(await digest(authSecret), account.authVerifier)) throw new ProtocolError("unauthenticated");
      await this.#verifyAccountTotp(account, totpCode, now);
      await this.#vault.disableTotp?.(now);
      return empty();
    }

    throw new ProtocolError("not_found");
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
