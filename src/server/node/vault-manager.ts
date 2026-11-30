import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import type { VaultLimits, VaultSummary } from "../../protocol/v1.ts";
import { ProtocolError, isId } from "../../protocol/validation.ts";
import { newSecret } from "../crypto.ts";
import { ProtocolService } from "../service.ts";
import type { VaultRegistryHooks } from "../service.ts";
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
}

function rewriteVaultRequest(request: Request, rest: string): Request {
  const url = new URL(request.url);
  url.pathname = `/v1/vault/${rest}`;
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

export class NodeVaultManager {
  readonly #directory: string;
  readonly #limits: Partial<VaultLimits> | undefined;
  readonly #requestsPerMinute: number | undefined;
  readonly #enrollmentRequestsPerMinute: number | undefined;
  readonly #now: (() => number) | undefined;
  readonly #primary: ManagedVault;
  readonly #secondary = new Map<string, ManagedVault>();
  readonly #loading = new Map<string, Promise<ManagedVault>>();

  constructor(options: NodeVaultManagerOptions) {
    this.#directory = options.directory;
    this.#limits = options.limits;
    this.#requestsPerMinute = options.requestsPerMinute;
    this.#enrollmentRequestsPerMinute = options.enrollmentRequestsPerMinute;
    this.#now = options.now;

    const wakeHub = new NodeWakeHub();
    const registry: VaultRegistryHooks = {
      listVaults: () => this.listVaults(),
      createVault: (encryptedName, vaultId) => this.createVault(encryptedName, vaultId),
      updateVaultName: (vaultId, encryptedName) => this.updateVaultName(vaultId, encryptedName),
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

  async #openSecondary(vaultId: string): Promise<ManagedVault> {
    const cached = this.#secondary.get(vaultId);
    if (cached) return cached;
    const inflight = this.#loading.get(vaultId);
    if (inflight) return inflight;

    const loader = (async () => {
      const dir = this.#vaultDirectory(vaultId);
      const vault = new SqliteVaultStore(join(dir, "vault.sqlite"), this.#limits);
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
    const store = new SqliteVaultStore(join(dir, "vault.sqlite"), this.#limits);
    try {
      store.provisionOwner(newSecret(), vaultId, encryptedName);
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
  }

  closeAllWake(): void {
    this.#primary.wakeHub.closeAll();
    for (const managed of this.#secondary.values()) {
      managed.wakeHub.closeAll();
    }
  }

  close(): void {
    this.closeAllWake();
    for (const managed of this.#secondary.values()) {
      managed.vault.close();
    }
    this.#secondary.clear();
    this.#primary.vault.close();
  }
}
