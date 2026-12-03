import { DatabaseSync } from "node:sqlite";
import type { SQLInputValue, StatementSync } from "node:sqlite";
import { protocolDefaults } from "../../protocol/v1.ts";
import type {
  ChangePage, ChangeQuery, CommitRequest, CommitResponse, Device, PageQuery,
  RegistrationMode, SnapshotPage, VaultLimits, VaultSummary, VersionDescriptor, VersionsPage,
} from "../../protocol/v1.ts";
import { ProtocolError, defaultUserQuotaBytes, parseCommitResponse, parseLimits, parseVersionDescriptor } from "../../protocol/validation.ts";
import { newSecret } from "../crypto.ts";
import type {
  AccountRecord, Authority, BlobObject, ServerConfigRecord, StagedBlob,
  UserInviteRecord, UserRecord, VaultIdentity, VaultStore,
} from "../stores.ts";
import { schema } from "./sqlite-schema.ts";

interface VaultState extends VaultIdentity {
  revision: number;
  namespaceRevision: number;
  blobBytes: number;
}

interface BlobRow extends BlobObject {
  state: "staging" | "ready" | "reclaiming" | "released";
  leaseUntil: number;
}

interface SnapshotState {
  id: string;
  revision: number;
  namespaceRevision: number;
  expiresAt: number;
}

type CursorState = (
  | { kind: "changes"; after: number; upper: number; limit: number }
  | { kind: "snapshot"; snapshotId: string; afterFileId: string; limit: number | null }
  | { kind: "versions"; fileId: string; before: number; limit: number }
) & { expiresAt: number };

const blobColumns = "id, object_key AS objectKey, size AS ciphertextBytes, digest, state, lease_until AS leaseUntil";
const minute = 60_000;
const defaultQuota = 10 * 1024 ** 3;
const schemaVersion = 7;

function fromDatabase<T>(value: string, parse: (value: unknown) => T): T {
  try {
    return parse(JSON.parse(value));
  } catch (cause) {
    throw new Error("Invalid vault metadata", { cause });
  }
}

function descriptor({ descriptor: value }: { descriptor: string }): VersionDescriptor {
  return fromDatabase(value, parseVersionDescriptor);
}

function useLimit(query: PageQuery, fallback: number, fixed: number | null = null): number {
  if (fixed !== null && query.limit !== undefined && query.limit !== fixed) throw new ProtocolError("invalid_input");
  return fixed ?? query.limit ?? fallback;
}

export class SqliteVaultStore implements VaultStore {
  #limits: VaultLimits;
  readonly #db: DatabaseSync;
  readonly #statements = new Map<string, StatementSync>();
  readonly #requests = new Map<string, { resetsAt: number; count: number }>();

  get limits(): VaultLimits {
    return this.#limits;
  }

  constructor(path: string, limits: Partial<VaultLimits> = {}) {
    const defaults = protocolDefaults;
    this.#limits = Object.freeze(parseLimits({
      maxPlaintextFileBytes: defaults.maxPlaintextFileBytes,
      maxCiphertextChunkBytes: defaults.maxCiphertextChunkBytes,
      maxPageSize: defaults.maxPageSize,
      maxVaultCiphertextBytes: defaultQuota,
      feedRetentionMs: defaults.feedRetentionMs,
      versionRetentionMs: defaults.versionRetentionMs,
      operationReplayWindowMs: defaults.operationReplayWindowMs,
      stagedUploadLeaseMs: defaults.stagedUploadLeaseMs,
      snapshotTtlMs: defaults.snapshotTtlMs,
      ...limits,
    }));
    this.#db = new DatabaseSync(path, { timeout: 5_000, enableForeignKeyConstraints: true });
    try {
      this.#db.exec(
        "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA temp_store = MEMORY; " +
        "PRAGMA cache_size = -16000; PRAGMA mmap_size = 67108864; PRAGMA trusted_schema = OFF;",
      );
      this.#transaction(() => {
        const version = this.#get<{ user_version: number }>("PRAGMA user_version")?.user_version;
        if (version === 0) {
          this.#db.exec(schema);
          this.#db.exec(`PRAGMA user_version = ${schemaVersion}`);
        } else if (version === 6 || version === 5 || version === 4 || version === 3 || version === 2 || (version === 1 && !this.#get("SELECT 1 FROM vault WHERE revision > 0"))) {
          if (version === 1) {
            this.#db.exec("ALTER TABLE vault ADD COLUMN key_proof_verifier TEXT;");
            this.#db.exec("ALTER TABLE devices ADD COLUMN key_confirmed INTEGER NOT NULL DEFAULT 0 CHECK (key_confirmed IN (0, 1));");
          }
          if (version <= 2) {
            this.#db.exec("ALTER TABLE vault ADD COLUMN last_backup_at INTEGER; ALTER TABLE devices ADD COLUMN observed_revision INTEGER;");
          }
          if (version <= 3) {
            this.#db.exec(`
              ALTER TABLE vault ADD COLUMN encrypted_name TEXT;
              ALTER TABLE vault ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0;
              ALTER TABLE devices ADD COLUMN device_name TEXT;
              ALTER TABLE devices ADD COLUMN last_seen_at INTEGER;
              CREATE TABLE IF NOT EXISTS registry (vault_id TEXT PRIMARY KEY, encrypted_name TEXT, created_at INTEGER NOT NULL) STRICT;
              CREATE TABLE IF NOT EXISTS confirmed_devices (device_id TEXT PRIMARY KEY) STRICT;
            `);
          }
          if (version <= 4) {
            this.#db.exec(`
              CREATE TABLE IF NOT EXISTS account (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                auth_salt TEXT NOT NULL,
                auth_verifier TEXT NOT NULL,
                wrapped_master_key TEXT NOT NULL,
                recovery_salt TEXT NOT NULL,
                recovery_verifier TEXT NOT NULL,
                recovery_wrapped_key TEXT NOT NULL,
                totp_secret TEXT,
                totp_pending_secret TEXT,
                totp_enabled INTEGER NOT NULL DEFAULT 0 CHECK (totp_enabled IN (0, 1)),
                totp_last_step INTEGER NOT NULL DEFAULT 0,
                updated_at INTEGER NOT NULL
              ) STRICT;
            `);
          }
          if (version <= 5) {
            this.#db.exec(`
              ALTER TABLE vault ADD COLUMN quota_bytes INTEGER;
              ALTER TABLE vault ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1));
              CREATE TABLE IF NOT EXISTS users (
                user_id TEXT PRIMARY KEY,
                username TEXT NOT NULL UNIQUE,
                is_primary INTEGER NOT NULL DEFAULT 0 CHECK (is_primary IN (0, 1)),
                quota_bytes INTEGER NOT NULL CHECK (quota_bytes > 0),
                created_at INTEGER NOT NULL,
                disabled_at INTEGER
              ) STRICT;
              CREATE TABLE IF NOT EXISTS user_invites (
                verifier TEXT PRIMARY KEY,
                quota_bytes INTEGER NOT NULL CHECK (quota_bytes > 0),
                expires_at INTEGER NOT NULL,
                created_at INTEGER NOT NULL
              ) STRICT;
              CREATE INDEX IF NOT EXISTS user_invites_expiry ON user_invites(expires_at);
            `);
          }
          if (version <= 6) {
            this.#db.exec(`
              ALTER TABLE user_invites ADD COLUMN invite_id TEXT;
              UPDATE user_invites SET invite_id = substr(verifier, 1, 16) WHERE invite_id IS NULL;
              CREATE UNIQUE INDEX IF NOT EXISTS user_invites_id ON user_invites(invite_id);
              CREATE TABLE IF NOT EXISTS server_config (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                admin_username TEXT,
                admin_salt TEXT,
                admin_hash TEXT,
                registration_mode TEXT NOT NULL DEFAULT 'invite' CHECK (registration_mode IN ('invite', 'open', 'closed')),
                default_quota_bytes INTEGER NOT NULL DEFAULT 1073741824 CHECK (default_quota_bytes > 0),
                max_users INTEGER,
                setup_at INTEGER
              ) STRICT;
              CREATE TABLE IF NOT EXISTS admin_sessions (
                token_hash TEXT PRIMARY KEY,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
              ) STRICT;
              CREATE INDEX IF NOT EXISTS admin_sessions_expiry ON admin_sessions(expires_at);
            `);
          }
          this.#db.exec(`PRAGMA user_version = ${schemaVersion}`);
        } else if (version !== schemaVersion) {
          throw new Error("Unsupported vault database schema");
        }
        const stored = this.#get<{ quotaBytes: number | null }>("SELECT quota_bytes AS quotaBytes FROM vault WHERE singleton = 1");
        if (stored?.quotaBytes !== null && stored?.quotaBytes !== undefined && limits.maxVaultCiphertextBytes === undefined) {
          this.#limits = Object.freeze({ ...this.#limits, maxVaultCiphertextBytes: stored.quotaBytes });
        }
      });
    } catch (error) {
      this.#db.close();
      throw error;
    }
  }

  close(): void {
    this.#db.close();
    this.#statements.clear();
  }

  #statement(sql: string): StatementSync {
    const cached = this.#statements.get(sql);
    if (cached) return cached;
    const statement = this.#db.prepare(sql);
    this.#statements.set(sql, statement);
    return statement;
  }

  #get<T extends object>(sql: string, ...input: SQLInputValue[]): T | undefined {
    return this.#statement(sql).get(...input) as T | undefined;
  }

  #all<T extends object>(sql: string, ...input: SQLInputValue[]): T[] {
    return this.#statement(sql).all(...input) as T[];
  }

  #run(sql: string, ...input: SQLInputValue[]): number {
    return Number(this.#statement(sql).run(...input).changes);
  }

  #transaction<T>(operation: () => T): T {
    this.#db.exec("BEGIN IMMEDIATE");
    try {
      const result = operation();
      this.#db.exec("COMMIT");
      return result;
    } catch (error) {
      if (this.#db.isTransaction) this.#db.exec("ROLLBACK");
      throw error;
    }
  }

  #state(): VaultState {
    const state = this.#get<VaultState>(`SELECT vault_id AS vaultId, generation, revision,
      namespace_revision AS namespaceRevision, blob_bytes AS blobBytes FROM vault WHERE singleton = 1`);
    if (!state) throw new Error("Vault owner has not been provisioned");
    return state;
  }

  checkReady(): void {
    this.#state();
  }

  headRevision(): { revision: number; generation: string } {
    const { revision, generation } = this.#state();
    return { revision, generation };
  }

  vaultSummary(): VaultSummary {
    const row = this.#get<{
      vaultId: string; generation: string; encryptedName: string | null;
      createdAtMs: number; revision: number; blobBytes: number;
    }>(`SELECT vault_id AS vaultId, generation, encrypted_name AS encryptedName, created_at AS createdAtMs,
      revision, blob_bytes AS blobBytes FROM vault WHERE singleton = 1`);
    if (!row) throw new Error("Vault owner has not been provisioned");
    return row;
  }

  setEncryptedName(encryptedName: string): VaultSummary {
    return this.#transaction(() => {
      this.#state();
      this.#run("UPDATE vault SET encrypted_name = ? WHERE singleton = 1", encryptedName);
      return this.vaultSummary();
    });
  }

  listRegisteredVaultIds(): { vaultId: string; encryptedName: string | null; createdAtMs: number }[] {
    return this.#all<{ vaultId: string; encryptedName: string | null; createdAtMs: number }>(
      "SELECT vault_id AS vaultId, encrypted_name AS encryptedName, created_at AS createdAtMs FROM registry ORDER BY created_at, vault_id");
  }

  registerVault(vaultId: string, encryptedName: string, createdAtMs: number): void {
    this.#transaction(() => {
      this.#run(`INSERT INTO registry(vault_id, encrypted_name, created_at) VALUES (?, ?, ?)
        ON CONFLICT(vault_id) DO UPDATE SET encrypted_name = excluded.encrypted_name`, vaultId, encryptedName, createdAtMs);
    });
  }

  ownerVerifier(): string {
    const row = this.#get<{ verifier: string }>("SELECT owner_verifier AS verifier FROM vault WHERE singleton = 1");
    if (!row) throw new Error("Vault owner has not been provisioned");
    return row.verifier;
  }

  setQuotaBytes(quotaBytes: number): void {
    this.#transaction(() => {
      this.#run("UPDATE vault SET quota_bytes = ? WHERE singleton = 1", quotaBytes);
      this.#limits = Object.freeze({ ...this.#limits, maxVaultCiphertextBytes: quotaBytes });
    });
  }

  setTenantDisabled(disabled: boolean): void {
    this.#transaction(() => {
      this.#run("UPDATE vault SET disabled = ? WHERE singleton = 1", disabled ? 1 : 0);
    });
  }

  isTenantDisabled(): boolean {
    const row = this.#get<{ disabled: number }>("SELECT disabled FROM vault WHERE singleton = 1");
    return row?.disabled === 1;
  }

  getServerConfig(): ServerConfigRecord {
    const row = this.#get<{
      adminUsername: string | null;
      adminSalt: string | null;
      adminHash: string | null;
      registrationMode: RegistrationMode;
      defaultQuotaBytes: number;
      maxUsers: number | null;
      setupAtMs: number | null;
    }>("SELECT admin_username AS adminUsername, admin_salt AS adminSalt, admin_hash AS adminHash, registration_mode AS registrationMode, default_quota_bytes AS defaultQuotaBytes, max_users AS maxUsers, setup_at AS setupAtMs FROM server_config WHERE singleton = 1");
    if (!row) {
      return {
        adminUsername: null,
        adminSalt: null,
        adminHash: null,
        registrationMode: "invite",
        defaultQuotaBytes: defaultUserQuotaBytes,
        maxUsers: null,
        setupAtMs: null,
      };
    }
    return row;
  }

  setupAdmin(record: {
    username: string;
    salt: string;
    hash: string;
    registrationMode: RegistrationMode;
    defaultQuotaBytes: number;
    maxUsers: number | null;
    now: number;
  }): ServerConfigRecord {
    return this.#transaction(() => {
      const existing = this.getServerConfig();
      if (existing.adminHash !== null) throw new ProtocolError("forbidden");
      this.#run(
        `INSERT INTO server_config(singleton, admin_username, admin_salt, admin_hash, registration_mode, default_quota_bytes, max_users, setup_at)
         VALUES (1, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(singleton) DO UPDATE SET
           admin_username = excluded.admin_username,
           admin_salt = excluded.admin_salt,
           admin_hash = excluded.admin_hash,
           registration_mode = excluded.registration_mode,
           default_quota_bytes = excluded.default_quota_bytes,
           max_users = excluded.max_users,
           setup_at = excluded.setup_at`,
        record.username, record.salt, record.hash, record.registrationMode, record.defaultQuotaBytes, record.maxUsers, record.now,
      );
      return this.getServerConfig();
    });
  }

  updateServerConfig(patch: {
    registrationMode?: RegistrationMode;
    defaultQuotaBytes?: number;
    maxUsers?: number | null;
    adminSalt?: string;
    adminHash?: string;
  }): ServerConfigRecord {
    return this.#transaction(() => {
      const current = this.getServerConfig();
      const nextMode = patch.registrationMode ?? current.registrationMode;
      const nextQuota = patch.defaultQuotaBytes ?? current.defaultQuotaBytes;
      const nextMaxUsers = patch.maxUsers !== undefined ? patch.maxUsers : current.maxUsers;
      const nextSalt = patch.adminSalt ?? current.adminSalt;
      const nextHash = patch.adminHash ?? current.adminHash;
      this.#run(
        `INSERT INTO server_config(singleton, admin_username, admin_salt, admin_hash, registration_mode, default_quota_bytes, max_users, setup_at)
         VALUES (1, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(singleton) DO UPDATE SET
           admin_salt = excluded.admin_salt,
           admin_hash = excluded.admin_hash,
           registration_mode = excluded.registration_mode,
           default_quota_bytes = excluded.default_quota_bytes,
           max_users = excluded.max_users`,
        current.adminUsername, nextSalt, nextHash, nextMode, nextQuota, nextMaxUsers, current.setupAtMs,
      );
      return this.getServerConfig();
    });
  }

  createAdminSession(tokenHash: string, expiresAtMs: number, now: number): void {
    this.#transaction(() => {
      this.#run("DELETE FROM admin_sessions WHERE expires_at <= ?", now);
      this.#run("INSERT INTO admin_sessions(token_hash, created_at, expires_at) VALUES (?, ?, ?)", tokenHash, now, expiresAtMs);
    });
  }

  verifyAdminSession(tokenHash: string, now: number): boolean {
    const row = this.#get<{ expiresAt: number }>("SELECT expires_at AS expiresAt FROM admin_sessions WHERE token_hash = ?", tokenHash);
    return row !== undefined && row.expiresAt > now;
  }

  deleteAdminSession(tokenHash: string): void {
    this.#run("DELETE FROM admin_sessions WHERE token_hash = ?", tokenHash);
  }

  issueUserInvite(inviteId: string, verifier: string, quotaBytes: number, expiresAtMs: number, now: number): void {
    this.#transaction(() => {
      this.#run("DELETE FROM user_invites WHERE expires_at <= ?", now);
      this.#run("INSERT INTO user_invites(verifier, invite_id, quota_bytes, expires_at, created_at) VALUES (?, ?, ?, ?, ?)",
        verifier, inviteId, quotaBytes, expiresAtMs, now);
    });
  }

  listUserInvites(now: number): UserInviteRecord[] {
    return this.#all<UserInviteRecord>(
      "SELECT invite_id AS inviteId, verifier, quota_bytes AS quotaBytes, expires_at AS expiresAtMs, created_at AS createdAtMs FROM user_invites WHERE expires_at > ? ORDER BY created_at DESC",
      now,
    );
  }

  revokeUserInvite(inviteId: string): boolean {
    return this.#run("DELETE FROM user_invites WHERE invite_id = ?", inviteId) > 0;
  }

  consumeUserInvite(verifier: string, now: number): { quotaBytes: number } {
    return this.#transaction(() => {
      this.#run("DELETE FROM user_invites WHERE expires_at <= ?", now);
      const row = this.#get<{ quotaBytes: number }>(
        "SELECT quota_bytes AS quotaBytes FROM user_invites WHERE verifier = ? AND expires_at > ?", verifier, now);
      if (!row) throw new ProtocolError("invitation_invalid");
      this.#run("DELETE FROM user_invites WHERE verifier = ?", verifier);
      return { quotaBytes: row.quotaBytes };
    });
  }

  createUser(record: UserRecord): void {
    this.#transaction(() => {
      const existing = this.#get("SELECT 1 FROM users WHERE username = ?", record.username);
      if (existing) throw new ProtocolError("name_conflict");
      this.#run(
        "INSERT INTO users(user_id, username, is_primary, quota_bytes, created_at, disabled_at) VALUES (?, ?, ?, ?, ?, ?)",
        record.userId, record.username, record.isPrimary ? 1 : 0, record.quotaBytes, record.createdAtMs, record.disabledAtMs);
    });
  }

  getUserByUsername(username: string): UserRecord | null {
    const row = this.#get<{
      userId: string; username: string; isPrimary: number; quotaBytes: number; createdAtMs: number; disabledAtMs: number | null;
    }>("SELECT user_id AS userId, username, is_primary AS isPrimary, quota_bytes AS quotaBytes, created_at AS createdAtMs, disabled_at AS disabledAtMs FROM users WHERE username = ?", username);
    if (!row) return null;
    return { ...row, isPrimary: row.isPrimary === 1 };
  }

  listUsers(): UserRecord[] {
    return this.#all<{
      userId: string; username: string; isPrimary: number; quotaBytes: number; createdAtMs: number; disabledAtMs: number | null;
    }>("SELECT user_id AS userId, username, is_primary AS isPrimary, quota_bytes AS quotaBytes, created_at AS createdAtMs, disabled_at AS disabledAtMs FROM users ORDER BY created_at, username")
      .map((row) => ({ ...row, isPrimary: row.isPrimary === 1 }));
  }

  updateUser(username: string, patch: { quotaBytes?: number; disabledAtMs?: number | null }): UserRecord {
    return this.#transaction(() => {
      const existing = this.getUserByUsername(username);
      if (!existing) throw new ProtocolError("not_found");
      const nextQuota = patch.quotaBytes ?? existing.quotaBytes;
      const nextDisabled = patch.disabledAtMs !== undefined ? patch.disabledAtMs : existing.disabledAtMs;
      this.#run("UPDATE users SET quota_bytes = ?, disabled_at = ? WHERE username = ?", nextQuota, nextDisabled, username);
      return { ...existing, quotaBytes: nextQuota, disabledAtMs: nextDisabled };
    });
  }

  claimPrimaryUsername(username: string, quotaBytes: number, now: number): UserRecord {
    return this.#transaction(() => {
      if (this.#get("SELECT 1 FROM users WHERE is_primary = 1")) throw new ProtocolError("name_conflict");
      if (this.#get("SELECT 1 FROM users WHERE username = ?", username)) throw new ProtocolError("name_conflict");
      const userId = this.#state().vaultId;
      const record: UserRecord = { userId, username, isPrimary: true, quotaBytes, createdAtMs: now, disabledAtMs: null };
      this.#run(
        "INSERT INTO users(user_id, username, is_primary, quota_bytes, created_at, disabled_at) VALUES (?, ?, ?, ?, ?, ?)",
        record.userId, record.username, 1, record.quotaBytes, record.createdAtMs, null);
      return record;
    });
  }

  isDeviceKeyConfirmed(deviceId: string): boolean {
    return Boolean(this.#get("SELECT 1 FROM confirmed_devices WHERE device_id = ?", deviceId) ||
      this.#get("SELECT 1 FROM devices WHERE id = ? AND key_confirmed = 1 AND revoked_at IS NULL", deviceId));
  }

  recordCheckpointHint(deviceId: string, revision: number): void {
    this.#run(`UPDATE devices SET observed_revision = ?
      WHERE id = ? AND revoked_at IS NULL
        AND COALESCE(observed_revision, -1) < ?
        AND ? <= (SELECT revision FROM vault WHERE singleton = 1)`, revision, deviceId, revision, revision);
  }

  metrics(now: number) {
    const state = this.#get<{ revision: number; lastBackupAt: number | null }>(
      "SELECT revision, last_backup_at AS lastBackupAt FROM vault WHERE singleton = 1");
    if (!state) throw new Error("Vault owner has not been provisioned");
    const minimum = this.#get<{ revision: number | null }>(
      "SELECT MIN(observed_revision) AS revision FROM devices WHERE revoked_at IS NULL AND key_confirmed = 1");
    return { vaultRevision: state.revision,
      observedCheckpointLag: minimum?.revision == null ? null : Math.max(0, state.revision - minimum.revision),
      backupAgeSeconds: state.lastBackupAt === null ? null : Math.max(0, Math.floor((now - state.lastBackupAt) / 1000)) };
  }

  provisionOwner(verifier: string, vaultId: string = crypto.randomUUID(), encryptedName: string | null = null): VaultIdentity {
    return this.#transaction(() => {
      if (this.#get("SELECT 1 FROM vault")) throw new Error("Vault owner is already provisioned");
      const generation = crypto.randomUUID();
      this.#run("INSERT INTO vault(singleton, vault_id, generation, owner_verifier, encrypted_name, created_at) VALUES (1, ?, ?, ?, ?, ?)",
        vaultId, generation, verifier, encryptedName, Date.now());
      return { vaultId, generation };
    });
  }

  #lastSeenCache = new Map<string, number>();

  authenticate(verifier: string): Authority | null {
    this.#state();
    if (this.#get("SELECT 1 FROM vault WHERE owner_verifier = ?", verifier)) return { kind: "owner" };
    const device = this.#get<{ id: string; confirmed: number }>("SELECT id, key_confirmed AS confirmed FROM devices WHERE verifier = ? AND revoked_at IS NULL", verifier);
    if (!device) return null;
    const now = Date.now();
    const prior = this.#lastSeenCache.get(device.id) ?? 0;
    if (now - prior >= 15 * minute) {
      this.#lastSeenCache.set(device.id, now);
      this.#run("UPDATE devices SET last_seen_at = ? WHERE id = ?", now, device.id);
    }
    return { kind: "device", deviceId: device.id, keyConfirmed: device.confirmed === 1 };
  }

  recordRequest(bucket: string, now: number, requestsPerMinute: number): number | null {
    if (this.#requests.size > 1_000) {
      for (const [key, item] of this.#requests) {
        if (item.resetsAt <= now) this.#requests.delete(key);
      }
    }
    const entry = this.#requests.get(bucket);
    if (!entry || entry.resetsAt <= now) {
      if (this.#requests.size >= 10_000) {
        const oldest = this.#requests.keys().next().value;
        if (oldest !== undefined) this.#requests.delete(oldest);
      }
      this.#requests.set(bucket, { resetsAt: now + minute, count: 1 });
      return null;
    }
    if (entry.count >= requestsPerMinute) return Math.ceil((entry.resetsAt - now) / 1000);
    entry.count++;
    return null;
  }

  issueInvitation(verifier: string, expiresAtMs: number, now: number): void {
    this.#transaction(() => {
      this.#run("DELETE FROM invitations WHERE expires_at <= ?", now);
      this.#run("INSERT INTO invitations(verifier, expires_at) VALUES (?, ?)", verifier, expiresAtMs);
    });
  }

  redeemInvitation(invitationVerifier: string, deviceId: string, deviceVerifier: string, now: number, deviceName?: string): VaultIdentity {
    return this.#transaction(() => {
      const { vaultId, generation } = this.#state();
      const invitation = this.#run("DELETE FROM invitations WHERE verifier = ? AND expires_at > ?", invitationVerifier, now);
      if (invitation !== 1) throw new ProtocolError("invitation_invalid");
      this.#run("INSERT INTO devices(id, verifier, enrolled_at, device_name, last_seen_at) VALUES (?, ?, ?, ?, ?)",
        deviceId, deviceVerifier, now, deviceName ?? null, now);
      return { vaultId, generation };
    });
  }

  enrollDirectDevice(deviceId: string, deviceVerifier: string, now: number, deviceName?: string): VaultIdentity {
    return this.#transaction(() => {
      const { vaultId, generation } = this.#state();
      this.#run("INSERT INTO devices(id, verifier, enrolled_at, device_name, last_seen_at) VALUES (?, ?, ?, ?, ?)",
        deviceId, deviceVerifier, now, deviceName ?? null, now);
      return { vaultId, generation };
    });
  }

  getAccount(): AccountRecord | null {
    const row = this.#get<{
      authSalt: string; authVerifier: string; wrappedMasterKey: string;
      recoverySalt: string; recoveryVerifier: string; recoveryWrappedKey: string;
      totpSecret: string | null; totpPendingSecret: string | null;
      totpEnabled: number; totpLastStep: number; updatedAtMs: number;
    }>(`SELECT auth_salt AS authSalt, auth_verifier AS authVerifier, wrapped_master_key AS wrappedMasterKey,
      recovery_salt AS recoverySalt, recovery_verifier AS recoveryVerifier, recovery_wrapped_key AS recoveryWrappedKey,
      totp_secret AS totpSecret, totp_pending_secret AS totpPendingSecret,
      totp_enabled AS totpEnabled, totp_last_step AS totpLastStep, updated_at AS updatedAtMs
      FROM account WHERE singleton = 1`);
    if (!row) return null;
    return { ...row, totpEnabled: row.totpEnabled === 1 };
  }

  saveAccount(account: AccountRecord): void {
    this.#transaction(() => {
      this.#state();
      this.#run(`INSERT INTO account(
          singleton, auth_salt, auth_verifier, wrapped_master_key,
          recovery_salt, recovery_verifier, recovery_wrapped_key,
          totp_secret, totp_pending_secret, totp_enabled, totp_last_step, updated_at
        ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(singleton) DO UPDATE SET
          auth_salt = excluded.auth_salt,
          auth_verifier = excluded.auth_verifier,
          wrapped_master_key = excluded.wrapped_master_key,
          recovery_salt = excluded.recovery_salt,
          recovery_verifier = excluded.recovery_verifier,
          recovery_wrapped_key = excluded.recovery_wrapped_key,
          totp_secret = excluded.totp_secret,
          totp_pending_secret = excluded.totp_pending_secret,
          totp_enabled = excluded.totp_enabled,
          totp_last_step = excluded.totp_last_step,
          updated_at = excluded.updated_at`,
        account.authSalt, account.authVerifier, account.wrappedMasterKey,
        account.recoverySalt, account.recoveryVerifier, account.recoveryWrappedKey,
        account.totpSecret, account.totpPendingSecret, account.totpEnabled ? 1 : 0,
        account.totpLastStep, account.updatedAtMs);
    });
  }

  setTotpPending(secret: string, now: number): void {
    this.#transaction(() => {
      this.#run("UPDATE account SET totp_pending_secret = ?, updated_at = ? WHERE singleton = 1", secret, now);
    });
  }

  enableTotp(secret: string, lastStep: number, now: number): void {
    this.#transaction(() => {
      this.#run("UPDATE account SET totp_secret = ?, totp_pending_secret = NULL, totp_enabled = 1, totp_last_step = ?, updated_at = ? WHERE singleton = 1",
        secret, lastStep, now);
    });
  }

  disableTotp(now: number): void {
    this.#transaction(() => {
      this.#run("UPDATE account SET totp_secret = NULL, totp_pending_secret = NULL, totp_enabled = 0, totp_last_step = 0, updated_at = ? WHERE singleton = 1", now);
    });
  }

  recordTotpStep(step: number): void {
    this.#run("UPDATE account SET totp_last_step = MAX(totp_last_step, ?) WHERE singleton = 1", step);
  }

  confirmDeviceKey(deviceId: string, proofVerifier: string, initialize: boolean, delegated = false): void {
    this.#transaction(() => {
      if (!delegated && !this.#get("SELECT 1 FROM devices WHERE id = ? AND revoked_at IS NULL", deviceId)) throw new ProtocolError("unauthenticated");
      const vault = this.#get<{ proof: string | null; revision: number }>("SELECT key_proof_verifier AS proof, revision FROM vault WHERE singleton = 1");
      if (!vault) throw new ProtocolError("unavailable");
      if (vault.proof === null) {
        if (!initialize) throw new ProtocolError("key_unconfirmed");
        if (vault.revision !== 0) throw new ProtocolError("unavailable");
        this.#run("UPDATE vault SET key_proof_verifier = ? WHERE singleton = 1", proofVerifier);
      } else if (vault.proof !== proofVerifier) {
        throw new ProtocolError("key_conflict");
      }
      if (delegated) {
        this.#run("INSERT OR IGNORE INTO confirmed_devices(device_id) VALUES (?)", deviceId);
      } else {
        this.#run("UPDATE devices SET key_confirmed = 1 WHERE id = ?", deviceId);
      }
    });
  }

  listDevices(): Device[] {
    return this.#all<{
      deviceId: string; enrolledAtMs: number; revokedAtMs: number | null;
      deviceName: string | null; lastSeenAtMs: number | null;
    }>("SELECT id AS deviceId, enrolled_at AS enrolledAtMs, revoked_at AS revokedAtMs, device_name AS deviceName, last_seen_at AS lastSeenAtMs FROM devices ORDER BY enrolled_at, id")
      .map(({ deviceId, enrolledAtMs, revokedAtMs, deviceName, lastSeenAtMs }) => ({
        deviceId,
        enrolledAtMs,
        revokedAtMs,
        ...(deviceName !== null ? { deviceName } : {}),
        ...(lastSeenAtMs !== null ? { lastSeenAtMs } : {}),
      }));
  }

  revokeDevice(deviceId: string, now: number): void {
    const updated = this.#run("UPDATE devices SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?", now, deviceId);
    if (updated !== 1) throw new ProtocolError("not_found");
  }

  beginStage(blob: BlobObject, now: number): StagedBlob {
    return this.#transaction(() => {
      const existing = this.#get<BlobRow>(`SELECT ${blobColumns} FROM blobs WHERE id = ?`, blob.id);
      const leaseUntil = now + this.limits.stagedUploadLeaseMs;
      if (existing) {
        if (existing.digest !== blob.digest || existing.ciphertextBytes !== blob.ciphertextBytes) throw new ProtocolError("blob_conflict");
        if (existing.state === "reclaiming") throw new ProtocolError("unavailable");
        if (existing.state !== "released") {
          this.#run("UPDATE blobs SET lease_until = MAX(lease_until, ?) WHERE id = ?", leaseUntil, blob.id);
          return { ...existing, ready: existing.state === "ready" };
        }
      }
      if (blob.ciphertextBytes > this.limits.maxVaultCiphertextBytes - this.#state().blobBytes) throw new ProtocolError("limit_exceeded");
      this.#run(`INSERT INTO blobs(id, object_key, size, digest, lease_until, state) VALUES (?, ?, ?, ?, ?, 'staging')
        ON CONFLICT(id) DO UPDATE SET object_key = excluded.object_key, lease_until = excluded.lease_until, state = 'staging'`,
        blob.id, blob.objectKey, blob.ciphertextBytes, blob.digest, leaseUntil);
      this.#run("UPDATE vault SET blob_bytes = blob_bytes + ? WHERE singleton = 1", blob.ciphertextBytes);
      return { ...blob, ready: false };
    });
  }

  finishStage(blob: BlobObject): void {
    const updated = this.#run("UPDATE blobs SET state = 'ready' WHERE id = ? AND object_key = ? AND state IN ('staging', 'ready')", blob.id, blob.objectKey);
    if (updated !== 1) throw new ProtocolError("unavailable");
  }

  readBlob(id: string, now: number): BlobObject {
    const result = this.#get<BlobObject>(`SELECT b.id, b.object_key AS objectKey, b.size AS ciphertextBytes, b.digest
      FROM blobs b WHERE b.id = ? AND b.state = 'ready' AND EXISTS (
        SELECT 1 FROM version_blobs vb JOIN versions v ON v.revision = vb.revision WHERE vb.blob_id = b.id AND (
          v.committed_at > ? OR EXISTS (SELECT 1 FROM heads h WHERE h.revision = v.revision) OR EXISTS (
            SELECT 1 FROM snapshot_versions sv JOIN snapshots s ON s.id = sv.snapshot_id WHERE sv.revision = v.revision AND s.expires_at > ?
          )
        )
      )`, id, now - Math.max(this.limits.versionRetentionMs, this.limits.feedRetentionMs), now);
    if (!result) throw new ProtocolError("not_found");
    return result;
  }

  replayCommit(operationId: string, requestDigest: string, now: number): CommitResponse | null {
    const prior = this.#get<{ digest: string; result: string | null; expiresAt: number }>(
      "SELECT digest, result, expires_at AS expiresAt FROM operations WHERE id = ?", operationId);
    if (!prior) return null;
    if (prior.digest !== requestDigest) throw new ProtocolError("operation_conflict");
    if (prior.expiresAt > now && prior.result !== null) return fromDatabase(prior.result, parseCommitResponse);
    throw new ProtocolError("stale_operation");
  }

  commit(request: CommitRequest, requestDigest: string, now: number): CommitResponse {
    return this.#transaction(() => {
      const prior = this.replayCommit(request.operationId, requestDigest, now);
      if (prior) return prior;
      if (request.issuedAtMs < now - this.limits.operationReplayWindowMs || request.issuedAtMs > now + protocolDefaults.maxOperationClockSkewMs) {
        throw new ProtocolError("stale_operation");
      }
      const state = this.#state();
      const head = this.#get<{ revision: number; pathTag: string | null }>("SELECT revision, path_tag AS pathTag FROM heads WHERE file_id = ?", request.fileId);
      if (request.kind === "create") {
        if (head) throw new ProtocolError("revision_conflict");
      } else {
        if (!head) throw new ProtocolError("not_found");
        if (head.revision !== request.expectedFileRevision) throw new ProtocolError("revision_conflict");
        if (head.pathTag === null && request.kind !== "restore") throw new ProtocolError("revision_conflict");
      }

      const namespaceChanged = request.kind === "create" || request.kind === "rename" || request.kind === "delete" ||
        (request.kind === "restore" && (head?.pathTag !== request.pathTag || request.expectedNamespaceRevision !== undefined));
      if (namespaceChanged && (!("expectedNamespaceRevision" in request) || request.expectedNamespaceRevision !== state.namespaceRevision)) {
        throw new ProtocolError("revision_conflict");
      }
      if (request.kind === "update" && request.pathTag !== head?.pathTag) throw new ProtocolError("invalid_input");
      if (request.pathTag !== null && this.#get("SELECT 1 FROM heads WHERE path_tag = ? AND file_id != ?", request.pathTag, request.fileId)) {
        throw new ProtocolError("name_conflict");
      }
      if (request.kind === "restore") this.#checkRestore(request, now);
      if (this.#get("SELECT 1 FROM operations WHERE version_id = ?", request.versionId)) throw new ProtocolError("operation_conflict");
      if (request.blobs.length !== 0 && state.blobBytes > this.limits.maxVaultCiphertextBytes) throw new ProtocolError("limit_exceeded");
      this.#checkBlobs(request, now);

      const revision = state.revision + 1;
      const namespaceRevision = state.namespaceRevision + Number(namespaceChanged);
      const version: VersionDescriptor = { ...request, revision, namespaceRevision, committedAtMs: now };
      const result: CommitResponse = { generation: state.generation, version };
      this.#run("INSERT INTO versions(revision, file_id, version_id, committed_at, descriptor) VALUES (?, ?, ?, ?, ?)",
        revision, request.fileId, request.versionId, now, JSON.stringify(version));
      for (const blob of request.blobs) this.#run("INSERT INTO version_blobs(revision, blob_id) VALUES (?, ?)", revision, blob.id);
      this.#run(`INSERT INTO heads(file_id, revision, path_tag) VALUES (?, ?, ?)
        ON CONFLICT(file_id) DO UPDATE SET revision = excluded.revision, path_tag = excluded.path_tag`, request.fileId, revision, request.pathTag);
      this.#run("UPDATE vault SET revision = ?, namespace_revision = ? WHERE singleton = 1", revision, namespaceRevision);
      this.#run("INSERT INTO operations(id, version_id, digest, result, expires_at) VALUES (?, ?, ?, ?, ?)", request.operationId, request.versionId, requestDigest,
        JSON.stringify(result), Math.max(now, request.issuedAtMs) + this.limits.operationReplayWindowMs + 1);
      return result;
    });
  }

  #checkRestore(request: Extract<CommitRequest, { kind: "restore" }>, now: number): void {
    if (request.restoredFromRevision > request.expectedFileRevision) throw new ProtocolError("invalid_input");
    const saved = this.#get<{ descriptor: string }>(`SELECT descriptor FROM versions v WHERE v.file_id = ? AND v.revision = ?
      AND (v.committed_at > ? OR EXISTS (SELECT 1 FROM heads h WHERE h.revision = v.revision))`,
      request.fileId, request.restoredFromRevision, now - this.limits.versionRetentionMs);
    if (!saved || descriptor(saved).kind === "delete") throw new ProtocolError("not_found");
  }

  #checkBlobs(request: CommitRequest, now: number): void {
    let total = 0;
    for (const reference of request.blobs) {
      const blob = this.#get<BlobRow>(`SELECT ${blobColumns} FROM blobs WHERE id = ?`, reference.id);
      if (!blob || blob.state !== "ready") throw new ProtocolError("not_found");
      if (blob.ciphertextBytes !== reference.ciphertextBytes) throw new ProtocolError("invalid_input");
      if (blob.leaseUntil <= now) this.readBlob(blob.id, now);
      if (blob.ciphertextBytes > this.limits.maxCiphertextChunkBytes) throw new ProtocolError("limit_exceeded");
      total += blob.ciphertextBytes - protocolDefaults.authenticationTagBytes;
    }
    if (total > this.limits.maxPlaintextFileBytes) throw new ProtocolError("limit_exceeded");
  }

  #loadCursor(token: string, now: number): CursorState | undefined {
    const row = this.#get<{ state: string }>("SELECT state FROM cursors WHERE token = ? AND expires_at > ?", token, now);
    return row === undefined ? undefined : JSON.parse(row.state) as CursorState;
  }

  #cursor(state: CursorState): string {
    const encoded = JSON.stringify(state);
    const existing = this.#get<{ token: string }>("SELECT token FROM cursors WHERE state = ?", encoded);
    if (existing) return existing.token;
    const token = newSecret();
    this.#run("INSERT INTO cursors(token, state, expires_at) VALUES (?, ?, ?)", token, encoded, state.expiresAt);
    return token;
  }

  changes(query: ChangeQuery, now: number): ChangePage | { snapshotCursor: string } {
    return this.#transaction(() => {
      const state = this.#state();
      const cursor = query.cursor === undefined ? undefined : this.#loadCursor(query.cursor, now);
      const snapshot = () => ({ snapshotCursor: this.#newSnapshotCursor(state, now) });
      if (query.cursor !== undefined && cursor?.kind !== "changes") return snapshot();
      const after = cursor?.kind === "changes" ? cursor.after : query.afterRevision ?? 0;
      const upper = cursor?.kind === "changes" ? cursor.upper : state.revision;
      const limit = useLimit(query, this.limits.maxPageSize, cursor?.kind === "changes" ? cursor.limit : null);
      const rows = this.#all<{ revision: number; descriptor: string }>(`SELECT revision, descriptor FROM versions
        WHERE revision > ? AND revision <= ? AND committed_at > ? ORDER BY revision LIMIT ?`,
        after, upper, now - this.limits.feedRetentionMs, limit);
      const expected = Math.max(0, Math.min(limit, upper - after));
      if (rows.length !== expected || rows.some((row, index) => row.revision !== after + index + 1)) return snapshot();
      const last = rows.at(-1)?.revision;
      const nextCursor = last !== undefined && last < upper
        ? this.#cursor({ kind: "changes", after: last, upper, limit, expiresAt: cursor?.expiresAt ?? now + this.limits.feedRetentionMs })
        : null;
      return { generation: state.generation, upperRevision: upper, changes: rows.map(descriptor), nextCursor };
    });
  }

  #newSnapshotCursor(state: VaultState, now: number): string {
    const snapshotId = crypto.randomUUID();
    const expiresAt = now + this.limits.snapshotTtlMs;
    this.#run("INSERT INTO snapshots(id, revision, namespace_revision, expires_at) VALUES (?, ?, ?, ?)",
      snapshotId, state.revision, state.namespaceRevision, expiresAt);
    this.#run(`INSERT INTO snapshot_versions(snapshot_id, file_id, revision)
      SELECT ?, file_id, revision FROM heads`, snapshotId);
    return this.#cursor({ kind: "snapshot", snapshotId, afterFileId: "", limit: null, expiresAt });
  }

  snapshot(query: PageQuery, now: number): SnapshotPage {
    return this.#transaction(() => {
      const state = this.#state();
      const cursor = this.#loadCursor(query.cursor ?? this.#newSnapshotCursor(state, now), now);
      if (cursor?.kind !== "snapshot") throw new ProtocolError("cursor_expired");
      const pinned = this.#get<SnapshotState>(`SELECT id, revision, namespace_revision AS namespaceRevision, expires_at AS expiresAt
        FROM snapshots WHERE id = ? AND expires_at > ?`, cursor.snapshotId, now);
      if (!pinned) throw new ProtocolError("cursor_expired");
      const limit = useLimit(query, this.limits.maxPageSize, cursor.limit);
      const rows = this.#all<{ fileId: string; descriptor: string }>(`SELECT sv.file_id AS fileId, v.descriptor FROM snapshot_versions sv
        JOIN versions v ON v.revision = sv.revision WHERE sv.snapshot_id = ? AND sv.file_id > ? ORDER BY sv.file_id LIMIT ?`,
        pinned.id, cursor.afterFileId, limit + 1);
      const page = rows.slice(0, limit);
      const last = page.at(-1);
      const nextCursor = rows.length > limit && last ? this.#cursor({
        kind: "snapshot", snapshotId: pinned.id, afterFileId: last.fileId, limit, expiresAt: pinned.expiresAt,
      }) : null;
      return { generation: state.generation, snapshotId: pinned.id, revision: pinned.revision,
        namespaceRevision: pinned.namespaceRevision, files: page.map(descriptor), nextCursor };
    });
  }

  versions(fileId: string, query: PageQuery, now: number): VersionsPage {
    return this.#transaction(() => {
      const state = this.#state();
      const head = this.#get<{ revision: number }>("SELECT revision FROM heads WHERE file_id = ?", fileId);
      if (!head) throw new ProtocolError("not_found");
      const cursor = query.cursor === undefined ? undefined : this.#loadCursor(query.cursor, now);
      if (query.cursor !== undefined && (cursor?.kind !== "versions" || cursor.fileId !== fileId)) throw new ProtocolError("cursor_expired");
      const limit = useLimit(query, this.limits.maxPageSize, cursor?.kind === "versions" ? cursor.limit : null);
      const rows = this.#all<{ revision: number; descriptor: string }>(`SELECT revision, descriptor FROM versions
        WHERE file_id = ? AND revision < ? AND (committed_at > ? OR revision = ?) ORDER BY revision DESC LIMIT ?`,
        fileId, cursor?.kind === "versions" ? cursor.before : head.revision + 1, now - this.limits.versionRetentionMs, head.revision, limit + 1);
      const page = rows.slice(0, limit);
      const last = page.at(-1);
      const nextCursor = rows.length > limit && last ? this.#cursor({
        kind: "versions", fileId, before: last.revision, limit, expiresAt: cursor?.expiresAt ?? now + this.limits.versionRetentionMs,
      }) : null;
      return { generation: state.generation, versions: page.map(descriptor), nextCursor };
    });
  }

  claimReclamation(now: number, protectedObjects: readonly string[]): BlobObject[] {
    return this.#transaction(() => {
      this.#run("DELETE FROM invitations WHERE expires_at <= ?", now);
      this.#run("DELETE FROM user_invites WHERE expires_at <= ?", now);
      this.#run("DELETE FROM requests WHERE resets_at <= ?", now);
      this.#run("DELETE FROM cursors WHERE expires_at <= ?", now);
      this.#run("DELETE FROM snapshots WHERE expires_at <= ?", now);
      this.#run("UPDATE operations SET result = NULL WHERE expires_at <= ? AND result IS NOT NULL", now);
      this.#run(`DELETE FROM versions WHERE committed_at <= ?
        AND NOT EXISTS (SELECT 1 FROM heads WHERE heads.revision = versions.revision)
        AND NOT EXISTS (SELECT 1 FROM snapshot_versions WHERE snapshot_versions.revision = versions.revision)`,
        now - Math.max(this.limits.feedRetentionMs, this.limits.versionRetentionMs));

      const blobs = this.#all<BlobRow>(`SELECT ${blobColumns} FROM blobs WHERE
        (state = 'reclaiming' OR (state IN ('staging', 'ready') AND lease_until <= ?
          AND NOT EXISTS (SELECT 1 FROM version_blobs WHERE blob_id = blobs.id)))
        AND id NOT IN (SELECT value FROM json_each(?)) ORDER BY lease_until LIMIT 100`, now, JSON.stringify(protectedObjects));
      for (const blob of blobs) this.#run("UPDATE blobs SET state = 'reclaiming' WHERE id = ?", blob.id);
      return blobs;
    });
  }

  finishReclamation(blob: BlobObject): void {
    this.#transaction(() => {
      const released = this.#run("UPDATE blobs SET state = 'released' WHERE id = ? AND object_key = ? AND state = 'reclaiming'", blob.id, blob.objectKey);
      if (released === 1) this.#run("UPDATE vault SET blob_bytes = blob_bytes - ? WHERE singleton = 1", blob.ciphertextBytes);
    });
  }
}
