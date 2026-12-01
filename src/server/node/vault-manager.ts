import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import type {
  AdminInviteResponse, AdminUpdateUserRequest, AdminUserSummary,
  UserSignupRequest, UserSignupResponse, VaultLimits, VaultSummary,
} from "../../protocol/v1.ts";
import { ProtocolError, isId, isUsername, normalizeUsername } from "../../protocol/validation.ts";
import { digest, newSecret } from "../crypto.ts";
import { ProtocolService, fakeAuthParams } from "../service.ts";
import type { AdminUserHooks, VaultRegistryHooks } from "../service.ts";
import { DiskBlobStore, syncDirectory } from "./disk-blobs.ts";
import { SqliteVaultStore } from "./sqlite-vault.ts";
import { NodeWakeHub } from "./wake.ts";

interface ManagedVault {
  vault: SqliteVaultStore;
  blobs: DiskBlobStore;
  service: ProtocolService;
  wakeHub: NodeWakeHub;
}

export interface WakeTarget {
  service: ProtocolService;
  wakeHub: NodeWakeHub;
}

export interface NodeVaultManagerOptions {
  directory: string;
  primaryVault: SqliteVaultStore;
  primaryBlobs: DiskBlobStore;
  limits?: Partial<VaultLimits>;
  requestsPerMinute?: number;
  enrollmentRequestsPerMinute?: number;
  now?: () => number;
  isTenant?: boolean;
}

function rewritePath(request: Request, nextPathname: string): Request {
  const url = new URL(request.url);
  url.pathname = nextPathname;
  const init: RequestInit & { duplex?: "half" } = {
    method: request.method,
    headers: request.headers,
  };
  if (request.body !== null) {
    init.body = request.body;
    init.duplex = "half";
  }
  return new Request(url, init);
}

function rewriteVaultRequest(request: Request, rest: string): Request {
  return rewritePath(request, `/v1/vault/${rest}`);
}

export class NodeVaultManager {
  readonly #directory: string;
  readonly #limits: Partial<VaultLimits> | undefined;
  readonly #requestsPerMinute: number | undefined;
  readonly #enrollmentRequestsPerMinute: number | undefined;
  readonly #now: (() => number) | undefined;
  readonly #isTenant: boolean;
  readonly #primary: ManagedVault;
  readonly #secondary = new Map<string, ManagedVault>();
  readonly #loading = new Map<string, Promise<ManagedVault>>();
  readonly #userTenants = new Map<string, NodeVaultManager>();
  readonly #loadingUsers = new Map<string, Promise<NodeVaultManager>>();

  constructor(options: NodeVaultManagerOptions) {
    this.#directory = options.directory;
    this.#limits = options.limits;
    this.#requestsPerMinute = options.requestsPerMinute;
    this.#enrollmentRequestsPerMinute = options.enrollmentRequestsPerMinute;
    this.#now = options.now;
    this.#isTenant = options.isTenant ?? false;

    const wakeHub = new NodeWakeHub();
    const registry: VaultRegistryHooks = {
      listVaults: () => this.listVaults(),
      createVault: (encryptedName, vaultId) => this.createVault(encryptedName, vaultId),
      updateVaultName: (vaultId, encryptedName) => this.updateVaultName(vaultId, encryptedName),
    };
    const users: AdminUserHooks | undefined = this.#isTenant
      ? undefined
      : {
          listUsers: () => this.#listUsers(),
          issueUserInvite: (quotaBytes, expiresAtMs, now) => this.#issueUserInvite(quotaBytes, expiresAtMs, now),
          updateUser: (username, patch, now) => this.#updateUser(username, patch, now),
          claimPrimaryUsername: (username, now) => this.#claimPrimaryUsername(username, now),
          signupUser: (request, now) => this.#signupUser(request, now),
        };
    const service = new ProtocolService({
      vault: options.primaryVault,
      blobs: options.primaryBlobs,
      ...(options.now ? { now: options.now } : {}),
      ...(options.requestsPerMinute !== undefined ? { requestsPerMinute: options.requestsPerMinute } : {}),
      ...(options.enrollmentRequestsPerMinute !== undefined ? { enrollmentRequestsPerMinute: options.enrollmentRequestsPerMinute } : {}),
      onCommit: (event) => wakeHub.notifyCommit(event),
      onRevoke: (deviceId) => this.#revokeAcrossAll(deviceId),
      registry,
      ...(users ? { users } : {}),
    });
    this.#primary = {
      vault: options.primaryVault,
      blobs: options.primaryBlobs,
      service,
      wakeHub,
    };
  }

  get primaryService(): ProtocolService {
    return this.#primary.service;
  }

  get primaryWakeHub(): NodeWakeHub {
    return this.#primary.wakeHub;
  }

  async checkReady(): Promise<void> {
    await this.#primary.service.checkReady();
  }

  #revokeAcrossAll(deviceId: string): void {
    this.#primary.wakeHub.revokeDevice(deviceId);
    for (const managed of this.#secondary.values()) {
      managed.wakeHub.revokeDevice(deviceId);
    }
  }

  #vaultDirectory(vaultId: string): string {
    return join(this.#directory, "vaults", vaultId);
  }

  #userDirectory(userId: string): string {
    return join(this.#directory, "users", userId);
  }

  #effectiveVaultLimits(): Partial<VaultLimits> {
    return {
      ...this.#limits,
      maxVaultCiphertextBytes: this.#primary.vault.limits.maxVaultCiphertextBytes,
    };
  }

  setTenantLimitsAndDisabled(quotaBytes?: number, disabled?: boolean): void {
    if (quotaBytes !== undefined) {
      this.#primary.vault.setQuotaBytes(quotaBytes);
      for (const managed of this.#secondary.values()) {
        managed.vault.setQuotaBytes(quotaBytes);
      }
    }
    if (disabled !== undefined) {
      this.#primary.vault.setTenantDisabled(disabled);
      for (const managed of this.#secondary.values()) {
        managed.vault.setTenantDisabled(disabled);
      }
      if (disabled) {
        this.#primary.wakeHub.kickAll(1008);
        for (const managed of this.#secondary.values()) {
          managed.wakeHub.kickAll(1008);
        }
      }
    }
  }

  async #openUserTenant(userId: string): Promise<NodeVaultManager> {
    const cached = this.#userTenants.get(userId);
    if (cached) return cached;
    const inflight = this.#loadingUsers.get(userId);
    if (inflight) return inflight;

    const loader = (async () => {
      const dir = this.#userDirectory(userId);
      const vault = new SqliteVaultStore(join(dir, "vault.sqlite"), this.#limits);
      try {
        vault.checkReady();
        const blobs = await DiskBlobStore.open(join(dir, "blobs"));
        const manager = new NodeVaultManager({
          directory: dir,
          primaryVault: vault,
          primaryBlobs: blobs,
          ...(this.#limits ? { limits: this.#limits } : {}),
          ...(this.#requestsPerMinute !== undefined ? { requestsPerMinute: this.#requestsPerMinute } : {}),
          ...(this.#enrollmentRequestsPerMinute !== undefined ? { enrollmentRequestsPerMinute: this.#enrollmentRequestsPerMinute } : {}),
          ...(this.#now ? { now: this.#now } : {}),
          isTenant: true,
        });
        this.#userTenants.set(userId, manager);
        return manager;
      } catch (error) {
        vault.close();
        throw error;
      } finally {
        this.#loadingUsers.delete(userId);
      }
    })();
    this.#loadingUsers.set(userId, loader);
    return loader;
  }

  async #issueUserInvite(quotaBytes: number, expiresAtMs: number, now: number): Promise<AdminInviteResponse> {
    const inviteCode = newSecret();
    this.#primary.vault.issueUserInvite(await digest(inviteCode), quotaBytes, expiresAtMs, now);
    return { inviteCode, quotaBytes, expiresAtMs };
  }

  async #listUsers(): Promise<AdminUserSummary[]> {
    const records = this.#primary.vault.listUsers();
    const summaries: AdminUserSummary[] = [];
    for (const user of records) {
      const manager = user.isPrimary ? this : await this.#openUserTenant(user.userId);
      const vaults = await manager.listVaults();
      const usedBytes = vaults.reduce((sum, item) => sum + item.blobBytes, 0);
      summaries.push({
        userId: user.userId,
        username: user.username,
        isPrimary: user.isPrimary,
        quotaBytes: user.quotaBytes,
        usedBytes,
        vaultCount: vaults.length,
        createdAtMs: user.createdAtMs,
        disabledAtMs: user.disabledAtMs,
      });
    }
    return summaries;
  }

  async #updateUser(username: string, patch: AdminUpdateUserRequest, now: number): Promise<AdminUserSummary> {
    const updated = this.#primary.vault.updateUser(username, {
      ...(patch.quotaBytes !== undefined ? { quotaBytes: patch.quotaBytes } : {}),
      ...(patch.disabled !== undefined ? { disabledAtMs: patch.disabled ? now : null } : {}),
    });
    const manager = updated.isPrimary ? this : await this.#openUserTenant(updated.userId);
    manager.setTenantLimitsAndDisabled(
      patch.quotaBytes,
      updated.isPrimary ? false : patch.disabled,
    );
    const vaults = await manager.listVaults();
    return {
      userId: updated.userId,
      username: updated.username,
      isPrimary: updated.isPrimary,
      quotaBytes: updated.quotaBytes,
      usedBytes: vaults.reduce((sum, item) => sum + item.blobBytes, 0),
      vaultCount: vaults.length,
      createdAtMs: updated.createdAtMs,
      disabledAtMs: updated.disabledAtMs,
    };
  }

  async #claimPrimaryUsername(username: string, now: number): Promise<AdminUserSummary> {
    const quotaBytes = this.#primary.vault.limits.maxVaultCiphertextBytes;
    const record = this.#primary.vault.claimPrimaryUsername(username, quotaBytes, now);
    const vaults = await this.listVaults();
    return {
      userId: record.userId,
      username: record.username,
      isPrimary: true,
      quotaBytes: record.quotaBytes,
      usedBytes: vaults.reduce((sum, item) => sum + item.blobBytes, 0),
      vaultCount: vaults.length,
      createdAtMs: record.createdAtMs,
      disabledAtMs: null,
    };
  }

  async #signupUser(request: UserSignupRequest, now: number): Promise<UserSignupResponse> {
    if (this.#primary.vault.getUserByUsername(request.username) !== null) {
      throw new ProtocolError("name_conflict");
    }
    const { quotaBytes } = this.#primary.vault.consumeUserInvite(await digest(request.inviteCode), now);
    const userId = crypto.randomUUID();
    const usersRoot = join(this.#directory, "users");
    const dir = this.#userDirectory(userId);
    await mkdir(dir, { recursive: true, mode: 0o700 });
    await DiskBlobStore.initialize(join(dir, "blobs"));
    const store = new SqliteVaultStore(join(dir, "vault.sqlite"), { ...this.#limits, maxVaultCiphertextBytes: quotaBytes });
    const deviceId = crypto.randomUUID();
    const deviceCredential = newSecret();
    try {
      const identity = store.provisionOwner(newSecret(), request.vaultId, null);
      store.setQuotaBytes(quotaBytes);
      store.saveAccount({
        authSalt: request.authSalt,
        authVerifier: await digest(request.authSecret),
        wrappedMasterKey: request.wrappedMasterKey,
        recoverySalt: request.recoverySalt,
        recoveryVerifier: await digest(request.recoveryAuthSecret),
        recoveryWrappedKey: request.recoveryWrappedKey,
        totpSecret: null,
        totpPendingSecret: null,
        totpEnabled: false,
        totpLastStep: 0,
        updatedAtMs: now,
      });
      store.enrollDirectDevice(deviceId, await digest(deviceCredential), now, request.deviceName);
      store.confirmDeviceKey(deviceId, await digest(request.keyProof), true, false);
      await syncDirectory(dir);
      await syncDirectory(usersRoot);
      this.#primary.vault.createUser({
        userId,
        username: request.username,
        isPrimary: false,
        quotaBytes,
        createdAtMs: now,
        disabledAtMs: null,
      });
      return {
        userId,
        username: request.username,
        quotaBytes,
        vaultId: identity.vaultId,
        generation: identity.generation,
        deviceId,
        deviceCredential,
      };
    } finally {
      store.close();
    }
  }

  async #openSecondary(vaultId: string): Promise<ManagedVault> {
    const cached = this.#secondary.get(vaultId);
    if (cached) return cached;
    const inflight = this.#loading.get(vaultId);
    if (inflight) return inflight;

    const loader = (async () => {
      const dir = this.#vaultDirectory(vaultId);
      const vault = new SqliteVaultStore(join(dir, "vault.sqlite"), this.#effectiveVaultLimits());
      try {
        vault.checkReady();
        const blobs = await DiskBlobStore.open(join(dir, "blobs"));
        const wakeHub = new NodeWakeHub();
        const service = new ProtocolService({
          vault,
          blobs,
          ...(this.#now ? { now: this.#now } : {}),
          ...(this.#requestsPerMinute !== undefined ? { requestsPerMinute: this.#requestsPerMinute } : {}),
          ...(this.#enrollmentRequestsPerMinute !== undefined ? { enrollmentRequestsPerMinute: this.#enrollmentRequestsPerMinute } : {}),
          onCommit: (event) => wakeHub.notifyCommit(event),
          authenticateExternal: async (verifier) => this.#primary.vault.authenticate(verifier),
        });
        const managed: ManagedVault = { vault, blobs, service, wakeHub };
        this.#secondary.set(vaultId, managed);
        return managed;
      } catch (error) {
        vault.close();
        throw error;
      } finally {
        this.#loading.delete(vaultId);
      }
    })();
    this.#loading.set(vaultId, loader);
    return loader;
  }

  async #resolveSecondary(vaultId: string): Promise<ManagedVault | null> {
    if (!isId(vaultId)) return null;
    const registered = this.#primary.vault.listRegisteredVaultIds();
    if (!registered.some((entry) => entry.vaultId === vaultId)) return null;
    return this.#openSecondary(vaultId);
  }

  async listVaults(): Promise<VaultSummary[]> {
    const results: VaultSummary[] = [this.#primary.vault.vaultSummary()];
    const registered = this.#primary.vault.listRegisteredVaultIds();
    for (const entry of registered) {
      const managed = await this.#openSecondary(entry.vaultId);
      results.push(managed.vault.vaultSummary());
    }
    return results;
  }

  async createVault(encryptedName: string, requestedVaultId?: string): Promise<VaultSummary> {
    const primarySummary = this.#primary.vault.vaultSummary();
    const vaultId = requestedVaultId ?? crypto.randomUUID();
    if (!isId(vaultId)) throw new ProtocolError("invalid_input");
    const registered = this.#primary.vault.listRegisteredVaultIds();
    if (vaultId === primarySummary.vaultId || registered.some((entry) => entry.vaultId === vaultId)) {
      throw new ProtocolError("name_conflict");
    }

    const vaultsRoot = join(this.#directory, "vaults");
    const dir = this.#vaultDirectory(vaultId);
    await mkdir(dir, { recursive: true, mode: 0o700 });
    await DiskBlobStore.initialize(join(dir, "blobs"));
    const store = new SqliteVaultStore(join(dir, "vault.sqlite"), this.#effectiveVaultLimits());
    try {
      store.provisionOwner(newSecret(), vaultId, encryptedName);
      store.setQuotaBytes(this.#primary.vault.limits.maxVaultCiphertextBytes);
      const summary = store.vaultSummary();
      await syncDirectory(dir);
      await syncDirectory(vaultsRoot);
      this.#primary.vault.registerVault(vaultId, encryptedName, summary.createdAtMs);
      return summary;
    } finally {
      store.close();
    }
  }

  async updateVaultName(vaultId: string, encryptedName: string): Promise<VaultSummary> {
    if (!isId(vaultId)) throw new ProtocolError("invalid_input");
    const primarySummary = this.#primary.vault.vaultSummary();
    if (vaultId === primarySummary.vaultId) {
      return this.#primary.vault.setEncryptedName(encryptedName);
    }
    const managed = await this.#resolveSecondary(vaultId);
    if (!managed) throw new ProtocolError("not_found");
    const summary = managed.vault.setEncryptedName(encryptedName);
    this.#primary.vault.registerVault(vaultId, encryptedName, summary.createdAtMs);
    return summary;
  }

  async handle(request: Request, clientAddress = "local"): Promise<Response> {
    const url = new URL(request.url);
    if (!this.#isTenant) {
      const userMatch = url.pathname.match(/^\/v1\/u\/([^/]+)(\/.*)$/);
      if (userMatch) {
        const [, rawUser, rest] = userMatch;
        if (!rawUser || !rest) {
          return Response.json({ error: "invalid_input" }, { status: 400, headers: { "cache-control": "no-store" } });
        }
        const username = normalizeUsername(decodeURIComponent(rawUser));
        if (!isUsername(username)) {
          return Response.json({ error: "invalid_input" }, { status: 400, headers: { "cache-control": "no-store" } });
        }
        const user = this.#primary.vault.getUserByUsername(username);
        if (!user || user.disabledAtMs !== null) {
          const now = (this.#now ?? Date.now)();
          if (rest === "/auth/params" && request.method === "GET") {
            const retry = this.#primary.vault.recordRequest(`enrollment:${clientAddress}`, now, this.#enrollmentRequestsPerMinute ?? 30);
            if (retry !== null) {
              return Response.json({ error: "throttled", retryAfterSeconds: retry }, {
                status: 429,
                headers: { "cache-control": "no-store", "retry-after": String(retry) },
              });
            }
            return Response.json(await fakeAuthParams(this.#primary.vault.ownerVerifier(), username), {
              headers: { "cache-control": "no-store" },
            });
          }
          if (rest === "/auth/login" || rest === "/auth/recover" || rest === "/auth/recovery-key") {
            const retry = this.#primary.vault.recordRequest(`enrollment:${clientAddress}`, now, this.#enrollmentRequestsPerMinute ?? 30);
            if (retry !== null) {
              return Response.json({ error: "throttled", retryAfterSeconds: retry }, {
                status: 429,
                headers: { "cache-control": "no-store", "retry-after": String(retry) },
              });
            }
            return Response.json({ error: "unauthenticated" }, { status: 401, headers: { "cache-control": "no-store" } });
          }
          return Response.json({ error: user ? "forbidden" : "not_found" }, {
            status: user ? 403 : 404,
            headers: { "cache-control": "no-store" },
          });
        }
        if (rest.startsWith("/admin/")) {
          return Response.json({ error: "not_found" }, { status: 404, headers: { "cache-control": "no-store" } });
        }
        const targetManager = user.isPrimary ? this : await this.#openUserTenant(user.userId);
        return targetManager.handle(rewritePath(request, `/v1${rest}`), clientAddress);
      }
    }

    const match = url.pathname.match(/^\/v1\/vaults\/([^/]+)\/(.+)$/);
    if (match) {
      const [, vaultId, rest] = match;
      if (!vaultId || !rest || !isId(vaultId)) {
        return Response.json({ error: "invalid_input" }, { status: 400, headers: { "cache-control": "no-store" } });
      }
      const primaryId = this.#primary.vault.vaultSummary().vaultId;
      if (vaultId === primaryId) {
        return this.#primary.service.handle(rewriteVaultRequest(request, rest), clientAddress);
      }
      const managed = await this.#resolveSecondary(vaultId);
      if (!managed) {
        return Response.json({ error: "not_found" }, { status: 404, headers: { "cache-control": "no-store" } });
      }
      return managed.service.handle(rewriteVaultRequest(request, rest), clientAddress);
    }
    return this.#primary.service.handle(request, clientAddress);
  }

  async resolveWake(pathname: string): Promise<WakeTarget | null> {
    if (!this.#isTenant) {
      const userMatch = pathname.match(/^\/v1\/u\/([^/]+)(\/.*)$/);
      if (userMatch) {
        const [, rawUser, rest] = userMatch;
        if (!rawUser || !rest) return null;
        const username = normalizeUsername(decodeURIComponent(rawUser));
        if (!isUsername(username)) return null;
        const user = this.#primary.vault.getUserByUsername(username);
        if (!user || user.disabledAtMs !== null) return null;
        const targetManager = user.isPrimary ? this : await this.#openUserTenant(user.userId);
        return targetManager.resolveWake(`/v1${rest}`);
      }
    }
    if (pathname === "/v1/vault/wake") {
      return { service: this.#primary.service, wakeHub: this.#primary.wakeHub };
    }
    const match = pathname.match(/^\/v1\/vaults\/([^/]+)\/wake$/);
    if (!match) return null;
    const vaultId = match[1];
    if (!vaultId || !isId(vaultId)) return null;
    const primaryId = this.#primary.vault.vaultSummary().vaultId;
    if (vaultId === primaryId) {
      return { service: this.#primary.service, wakeHub: this.#primary.wakeHub };
    }
    const managed = await this.#resolveSecondary(vaultId);
    if (!managed) return null;
    return { service: managed.service, wakeHub: managed.wakeHub };
  }

  async collectGarbage(): Promise<void> {
    await this.#primary.service.collectGarbage();
    for (const managed of this.#secondary.values()) {
      await managed.service.collectGarbage();
    }
    for (const tenant of this.#userTenants.values()) {
      await tenant.collectGarbage();
    }
  }

  closeAllWake(): void {
    this.#primary.wakeHub.closeAll();
    for (const managed of this.#secondary.values()) {
      managed.wakeHub.closeAll();
    }
    for (const tenant of this.#userTenants.values()) {
      tenant.closeAllWake();
    }
  }

  close(): void {
    this.closeAllWake();
    for (const tenant of this.#userTenants.values()) {
      tenant.close();
    }
    this.#userTenants.clear();
    for (const managed of this.#secondary.values()) {
      managed.vault.close();
    }
    this.#secondary.clear();
    this.#primary.vault.close();
  }
}
