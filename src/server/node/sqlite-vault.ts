import { DatabaseSync } from "node:sqlite";
import type { SQLInputValue, StatementSync } from "node:sqlite";
import { protocolDefaults } from "../../protocol/v1.ts";
import type {
  ChangePage, ChangeQuery, CommitRequest, CommitResponse, Device, PageQuery,
  SnapshotPage, VaultLimits, VersionDescriptor, VersionsPage,
} from "../../protocol/v1.ts";
import { ProtocolError, parseCommitResponse, parseLimits, parseVersionDescriptor } from "../../protocol/validation.ts";
import { newSecret } from "../crypto.ts";
import type { Authority, BlobObject, StagedBlob, VaultIdentity, VaultStore } from "../stores.ts";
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
const schemaVersion = 3;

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
  readonly limits: VaultLimits;
  readonly #db: DatabaseSync;
  readonly #statements = new Map<string, StatementSync>();

  constructor(path: string, limits: Partial<VaultLimits> = {}) {
    const defaults = protocolDefaults;
    this.limits = Object.freeze(parseLimits({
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
      this.#db.exec("PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA trusted_schema = OFF;");
      this.#transaction(() => {
        const version = this.#get<{ user_version: number }>("PRAGMA user_version")?.user_version;
        if (version === 0) {
          this.#db.exec(schema);
          this.#db.exec(`PRAGMA user_version = ${schemaVersion}`);
        } else if (version === 2 || (version === 1 && !this.#get("SELECT 1 FROM vault WHERE revision > 0"))) {
          if (version === 1) {
            this.#db.exec("ALTER TABLE vault ADD COLUMN key_proof_verifier TEXT;");
            this.#db.exec("ALTER TABLE devices ADD COLUMN key_confirmed INTEGER NOT NULL DEFAULT 0 CHECK (key_confirmed IN (0, 1));");
          }
          this.#db.exec("ALTER TABLE vault ADD COLUMN last_backup_at INTEGER; ALTER TABLE devices ADD COLUMN observed_revision INTEGER;");
          this.#db.exec(`PRAGMA user_version = ${schemaVersion}`);
        } else if (version !== schemaVersion) {
          throw new Error("Unsupported vault database schema");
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

  recordCheckpointHint(deviceId: string, revision: number): void {
    this.#run(`UPDATE devices SET observed_revision = MAX(COALESCE(observed_revision, 0), ?)
      WHERE id = ? AND revoked_at IS NULL AND ? <= (SELECT revision FROM vault WHERE singleton = 1)`, revision, deviceId, revision);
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

  provisionOwner(verifier: string): VaultIdentity {
    return this.#transaction(() => {
      if (this.#get("SELECT 1 FROM vault")) throw new Error("Vault owner is already provisioned");
      const vaultId = crypto.randomUUID();
      const generation = crypto.randomUUID();
      this.#run("INSERT INTO vault(singleton, vault_id, generation, owner_verifier) VALUES (1, ?, ?, ?)", vaultId, generation, verifier);
      return { vaultId, generation };
    });
  }

  authenticate(verifier: string): Authority | null {
    this.#state();
    if (this.#get("SELECT 1 FROM vault WHERE owner_verifier = ?", verifier)) return { kind: "owner" };
    const device = this.#get<{ id: string; confirmed: number }>("SELECT id, key_confirmed AS confirmed FROM devices WHERE verifier = ? AND revoked_at IS NULL", verifier);
    return device ? { kind: "device", deviceId: device.id, keyConfirmed: device.confirmed === 1 } : null;
  }

  recordRequest(bucket: string, now: number, requestsPerMinute: number): number | null {
    return this.#transaction(() => {
      const entry = this.#get<{ count: number; resetsAt: number }>("SELECT count, resets_at AS resetsAt FROM requests WHERE bucket = ?", bucket);
      if (!entry || entry.resetsAt <= now) {
        this.#run(`INSERT INTO requests(bucket, resets_at, count) VALUES (?, ?, 1)
          ON CONFLICT(bucket) DO UPDATE SET resets_at = excluded.resets_at, count = 1`, bucket, now + minute);
      } else {
        if (entry.count >= requestsPerMinute) return Math.ceil((entry.resetsAt - now) / 1000);
        this.#run("UPDATE requests SET count = count + 1 WHERE bucket = ?", bucket);
      }
      return null;
    });
  }

  issueInvitation(verifier: string, expiresAtMs: number, now: number): void {
    this.#transaction(() => {
      this.#run("DELETE FROM invitations WHERE expires_at <= ?", now);
      this.#run("INSERT INTO invitations(verifier, expires_at) VALUES (?, ?)", verifier, expiresAtMs);
    });
  }

  redeemInvitation(invitationVerifier: string, deviceId: string, deviceVerifier: string, now: number): VaultIdentity {
    return this.#transaction(() => {
      const { vaultId, generation } = this.#state();
      const invitation = this.#run("DELETE FROM invitations WHERE verifier = ? AND expires_at > ?", invitationVerifier, now);
      if (invitation !== 1) throw new ProtocolError("invitation_invalid");
      this.#run("INSERT INTO devices(id, verifier, enrolled_at) VALUES (?, ?, ?)", deviceId, deviceVerifier, now);
      return { vaultId, generation };
    });
  }

  confirmDeviceKey(deviceId: string, proofVerifier: string, initialize: boolean): void {
    this.#transaction(() => {
      if (!this.#get("SELECT 1 FROM devices WHERE id = ? AND revoked_at IS NULL", deviceId)) throw new ProtocolError("unauthenticated");
      const vault = this.#get<{ proof: string | null; revision: number }>("SELECT key_proof_verifier AS proof, revision FROM vault WHERE singleton = 1");
      if (!vault) throw new ProtocolError("unavailable");
      if (vault.proof === null) {
        if (!initialize) throw new ProtocolError("key_unconfirmed");
        if (vault.revision !== 0) throw new ProtocolError("unavailable");
        this.#run("UPDATE vault SET key_proof_verifier = ? WHERE singleton = 1", proofVerifier);
      } else if (vault.proof !== proofVerifier) {
        throw new ProtocolError("key_conflict");
      }
      this.#run("UPDATE devices SET key_confirmed = 1 WHERE id = ?", deviceId);
    });
  }

  listDevices(): Device[] {
    return this.#all<Device>("SELECT id AS deviceId, enrolled_at AS enrolledAtMs, revoked_at AS revokedAtMs FROM devices ORDER BY enrolled_at, id");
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
