import { canonicalCommit, isId, parseCommitRequest } from "../protocol/validation.ts";
import type { ChangePage, VaultLimits, VersionDescriptor } from "../protocol/v1.ts";
import { ApiError, VaultApi } from "./api.ts";
import { IncomingApply } from "./apply.ts";
import type { ApplyPoint } from "./apply.ts";
import { IntegrityError, VaultCrypto, contentDigest, mapConcurrent } from "./crypto.ts";
import type { AuthenticatedVersion, OperationInput } from "./crypto.ts";
import { DurableJournal, report } from "./journal.ts";
import type { Bytes, FileIntent, Head, JournalState, PendingIncoming, PendingSnapshot } from "./journal.ts";
import type { SyncFilter } from "./filter.ts";
import { isAutoMergeablePath, merge3 } from "./merge.ts";
import { PortablePaths, foldPath, pathsOverlap } from "./paths.ts";
import { observeFile } from "./vault.ts";
import type { LocalVault } from "./vault.ts";

class Paused extends Error {}

interface Candidate {
  fileId: string;
  path: string;
  localPath: string;
  bytes: Bytes | null;
  digest: string | null;
  input: { kind: "create" } | { kind: "update" } | { kind: "delete" } | { kind: "rename" } | { kind: "restore"; fromRevision: number };
  head?: Head;
  intentId?: string;
}

interface LocalName { localPath: string; path: string; key: string }

interface CachedStat {
  size: number;
  mtimeMs: number;
  digest: string;
}

interface HeadIndex {
  byKey: Map<string, { fileId: string; head: Head }>;
  ancestors: Set<string>;
}

interface UploadScanCache {
  names: Map<string, LocalName>;
  index: HeadIndex;
}

type PrefetchedVersion = Promise<
  | { ok: true; authenticated: AuthenticatedVersion; bytes: Bytes | null; filtered: boolean }
  | { ok: false; error: unknown }
>;

export interface SyncOptions {
  fullScan?: boolean;
  skipCatchUp?: boolean;
}

export interface MissingLocalFile {
  fileId: string;
  path: string;
  localPath: string;
  revision: number;
}

export interface DeletedFileEntry {
  fileId: string;
  path: string;
  revision: number;
}

export interface SyncProgress {
  phase: "pulling" | "pushing";
  done: number;
  total: number;
}

export interface ReconcilerEvent {
  kind: "upload" | "download" | "rename" | "delete" | "restore" | "conflict" | "skip" | "error" | "info";
  path?: string;
  detail?: string;
  bytes?: number;
}

export interface ReconcilerOptions {
  api: VaultApi;
  crypto: VaultCrypto;
  journal: DurableJournal;
  vault: LocalVault;
  paths: PortablePaths;
  filter?: SyncFilter;
  autoMergeText?: () => boolean;
  cacheLimitsMs?: number;
  now?: () => number;
  pageSize?: number;
  interrupt?: (point: ApplyPoint) => void;
  onEvent?: (event: ReconcilerEvent) => void;
  onProgress?: (progress: SyncProgress | null) => void;
}

type LocalIntent = { kind: "delete"; path: string } | { kind: "rename"; path: string; destination: string }
  | { kind: "restore"; path: string; fromRevision: number };

function ancestorPrefixes(key: string): string[] {
  const prefixes: string[] = [];
  for (let slash = key.lastIndexOf("/"); slash !== -1; slash = key.lastIndexOf("/", slash - 1)) {
    prefixes.push(key.slice(0, slash));
  }
  return prefixes;
}

export class Reconciler {
  readonly #options: ReconcilerOptions;
  readonly #statCache = new Map<string, CachedStat>();
  readonly #dirty = new Set<string>();
  readonly #loggedSkips = new Set<string>();
  #cachedLimits: { value: VaultLimits; fetchedAt: number } | null = null;
  #tail: Promise<void> = Promise.resolve();

  constructor(options: ReconcilerOptions) {
    this.#options = options;
  }

  #emitSkip(path: string, reason: string): void {
    const key = `${path}:${reason}`;
    if (this.#loggedSkips.has(key)) return;
    this.#loggedSkips.add(key);
    this.#options.onEvent?.({ kind: "skip", path, detail: reason });
  }

  idle(): Promise<void> {
    return this.#tail;
  }

  markDirty(path: string): void {
    this.#statCache.delete(path);
    this.#dirty.add(path);
  }

  clearStatCache(): void {
    this.#statCache.clear();
    this.#loggedSkips.clear();
  }

  #queue<T>(operation: () => Promise<T>): Promise<T> {
    const task = this.#tail.then(operation);
    this.#tail = task.then(() => {}, () => {});
    return task;
  }

  observe(intent: LocalIntent): Promise<void> {
    this.markDirty(intent.path);
    if (intent.kind === "rename") this.markDirty(intent.destination);
    return this.#queue(async () => {
      const state = await this.#options.journal.read();
      const source = this.#options.paths.inspect(intent.path);
      if (source.kind !== "included") return;
      if (this.#options.filter && !this.#options.filter.shouldSync(source.path).allowed) return;
      if (intent.kind === "delete" && (this.#options.vault.size ? await this.#options.vault.size(intent.path) !== null :
        await this.#options.vault.read(intent.path) !== null)) return;
      const chained = state.intents.find((record) => record.kind === "rename" && record.destination === intent.path);
      const matched = Object.entries(state.heads).filter(([, head]) => (intent.kind === "restore" || head.digest !== null) && head.localPath === intent.path)
        .sort(([, left], [, right]) => right.revision - left.revision)[0];
      const fileId = chained?.fileId ?? matched?.[0];
      const head = fileId === undefined ? undefined : state.heads[fileId];
      if (fileId === undefined || !head) return;
      this.#addIntent(state, { ...intent, path: head.path, fileId, revision: chained?.revision ?? head.revision, id: crypto.randomUUID() });
      await this.#save(state);
    });
  }

  restoreFile(fileId: string, fromRevision: number, destination?: string): Promise<void> {
    return this.#queue(async () => {
      const state = await this.#options.journal.read();
      const head = isId(fileId) ? state.heads[fileId] : undefined;
      if (!head || !Number.isSafeInteger(fromRevision) || fromRevision <= 0 || fromRevision > head.revision) throw new Error("Unknown retained file version");
      if (destination !== undefined && this.#options.paths.inspect(destination).kind !== "included") throw new Error("Invalid restore path");
      this.#addIntent(state, { kind: "restore", path: head.path, fileId, revision: head.revision, id: crypto.randomUUID(),
        fromRevision, ...(destination === undefined ? {} : { destination }) });
      await this.#save(state);
    });
  }

  dismissIssues(): Promise<void> {
    return this.#queue(async () => {
      const state = await this.#options.journal.read();
      state.issueList = state.issueList.filter(({ kind }) => !["conflict", "collision", "unsupported"].includes(kind));
      const kept: string[] = [];
      for (const path of state.protectedFiles) {
        const exists = this.#options.vault.size
          ? await this.#options.vault.size(path) !== null
          : await this.#options.vault.read(path) !== null;
        if (exists) kept.push(path);
      }
      state.protectedFiles = kept;
      await this.#save(state);
    });
  }

  resumeHeldFile(fileId: string): Promise<void> {
    return this.#queue(async () => {
      const state = await this.#options.journal.read();
      const head = isId(fileId) ? state.heads[fileId] : undefined;
      if (!head || !head.held) return;
      head.held = false;
      state.protectedFiles = state.protectedFiles.filter((path) => path !== head.localPath);
      this.markDirty(head.localPath);
      await this.#save(state);
    });
  }

  missingLocalFiles(): Promise<MissingLocalFile[]> {
    return this.#queue(async () => {
      const state = await this.#options.journal.read();
      const present = new Set(await this.#options.vault.list());
      const intentIds = new Set(state.intents.map(({ fileId }) => fileId));
      const missing: MissingLocalFile[] = [];
      for (const [fileId, head] of Object.entries(state.heads)) {
        if (head.digest === null || head.held || intentIds.has(fileId) || present.has(head.localPath)) continue;
        if (this.#options.filter && !this.#options.filter.shouldSync(head.path).allowed) continue;
        const exists = this.#options.vault.size
          ? await this.#options.vault.size(head.localPath) !== null
          : await this.#options.vault.read(head.localPath) !== null;
        if (!exists) missing.push({ fileId, path: head.path, localPath: head.localPath, revision: head.revision });
      }
      return missing.sort((left, right) => left.path.localeCompare(right.path));
    });
  }

  deletedFiles(): Promise<DeletedFileEntry[]> {
    return this.#queue(async () => {
      const state = await this.#options.journal.read();
      const deleted: DeletedFileEntry[] = [];
      for (const [fileId, head] of Object.entries(state.heads)) {
        if (head.digest === null) {
          deleted.push({ fileId, path: head.path, revision: head.revision });
        }
      }
      return deleted.sort((left, right) => right.revision - left.revision);
    });
  }

  async #fetchVersionBytes(state: JournalState, fileId: string, revision: number): Promise<{ path: string; bytes: Bytes } | null> {
    if (!isId(fileId)) throw new Error("Invalid file identity");
    let cursor: string | null = null;
    do {
      const page = await this.#options.api.versions(fileId, cursor);
      if (page.generation !== state.checkpoint?.generation) throw new IntegrityError("Version history has a different generation");
      const target = page.versions.find((entry) => entry.revision === revision);
      if (target) {
        if (target.fileId !== fileId) throw new IntegrityError("Version history contains an unrelated file");
        if (target.kind === "delete") return null;
        const authenticated = await this.#options.crypto.authenticate(target);
        const bytes = await this.#download(target, authenticated);
        if (bytes === null) return null;
        return { path: authenticated.path, bytes };
      }
      cursor = page.nextCursor;
    } while (cursor !== null);
    return null;
  }

  downloadVersionBytes(fileId: string, revision: number): Promise<{ path: string; bytes: Bytes } | null> {
    return this.#queue(async () => {
      const state = await this.#options.journal.read();
      return this.#fetchVersionBytes(state, fileId, revision);
    });
  }

  applyFilterChange(): Promise<void> {
    this.#loggedSkips.clear();
    return this.#queue(async () => {
      if (!this.#options.filter) return;
      const state = await this.#options.journal.read();
      let changed = false;
      for (const [fileId, head] of Object.entries(state.heads)) {
        if (head.digest !== "filtered" || !head.held) continue;
        if (!this.#options.filter.shouldSync(head.path).allowed) continue;
        const page = await this.#options.api.versions(fileId, null);
        if (page.generation !== state.checkpoint?.generation) continue;
        const current = page.versions.find(({ revision }) => revision === head.revision);
        if (!current || current.fileId !== fileId || current.kind === "delete") continue;
        const authenticated = await this.#options.crypto.authenticate(current);
        if (!this.#options.filter.shouldSync(authenticated.path, authenticated.plaintextBytes).allowed) continue;
        const exists = this.#options.vault.size
          ? await this.#options.vault.size(head.localPath) !== null
          : await this.#options.vault.read(head.localPath) !== null;
        if (!exists) {
          const bytes = await this.#download(current, authenticated);
          if (bytes !== null) {
            const res = await this.#options.vault.createExclusive(head.localPath, bytes);
            if (res === "applied") {
              head.digest = await contentDigest(bytes);
              head.held = false;
              this.markDirty(head.localPath);
              this.#options.onEvent?.({ kind: "download", path: head.localPath, bytes: bytes.byteLength });
              changed = true;
            }
          }
        } else {
          head.held = false;
          this.markDirty(head.localPath);
          changed = true;
        }
      }
      if (changed) await this.#save(state);
    });
  }

  redownloadFile(fileId: string): Promise<void> {
    return this.#queue(async () => {
      const state = await this.#options.journal.read();
      const head = isId(fileId) ? state.heads[fileId] : undefined;
      if (!head || head.digest === null) throw new Error("Unknown synced file");
      const page = await this.#options.api.versions(fileId, null);
      if (page.generation !== state.checkpoint?.generation) throw new IntegrityError("Version history has a different generation");
      const current = page.versions.find(({ revision }) => revision === head.revision);
      if (!current || current.fileId !== fileId || current.kind === "delete") throw new Error("Current file version is unavailable");
      const authenticated = await this.#options.crypto.authenticate(current);
      const bytes = await this.#download(current, authenticated);
      if (bytes === null) throw new Error("Current file version has no content");
      const result = await this.#options.vault.createExclusive(head.localPath, bytes);
      if (result === "changed") throw new Error("The local file already exists");
      if (result === "unsupported") throw new Error("Host cannot restore this file path");
      this.markDirty(head.localPath);
    });
  }

  #addIntent(state: JournalState, intent: FileIntent): void {
    state.intents = state.intents.filter(({ fileId }) => fileId !== intent.fileId);
    state.intents.push(intent);
  }

  confirmRecovery(): Promise<void> {
    return this.#queue(async () => {
      const state = await this.#options.journal.read();
      if (state.recoveryRequested === null) throw new Error("No recovered generation awaits confirmation");
      state.recoveryApproved = state.recoveryRequested;
      await this.#save(state);
    });
  }

  async #getLimits(): Promise<VaultLimits> {
    const ttl = this.#options.cacheLimitsMs ?? 0;
    const now = this.#options.now?.() ?? Date.now();
    if (ttl > 0 && this.#cachedLimits !== null && now - this.#cachedLimits.fetchedAt < ttl) {
      return this.#cachedLimits.value;
    }
    const limits = await this.#options.api.limits();
    if (ttl > 0) this.#cachedLimits = { value: limits, fetchedAt: now };
    return limits;
  }

  sync(options: SyncOptions = {}): Promise<void> {
    const fullScan = options.fullScan ?? true;
    const skipCatchUp = options.skipCatchUp ?? false;
    return this.#queue(async () => {
      const state = await this.#options.journal.read();
      state.issueList = state.issueList.filter(({ kind }) => !["unavailable", "integrity", "rollback", "recovery"].includes(kind));
      try {
        await this.#resumeIncoming(state);
        const limits = await this.#getLimits();
        const canSkipCatchUp = skipCatchUp && state.checkpoint !== null && state.snapshot === null &&
          state.outgoing === null && state.incoming === null && state.recoveryRequested === null;
        if (!canSkipCatchUp) {
          await this.#catchUp(state, limits, true);
        }
        const checked = new Set<string>();
        let scanCache: UploadScanCache | null = null;
        let pushed = 0;
        for (let attempts = 0;;) {
          if (scanCache === null) {
            scanCache = { names: await this.#localNames(state), index: this.#indexHeads(state) };
          }
          const candidate = await this.#candidate(state, limits, checked, fullScan, scanCache);
          if (candidate === null) break;
          pushed++;
          this.#options.onProgress?.({ phase: "pushing", done: pushed, total: pushed });
          await this.#stageOutgoing(state, candidate, limits);
          const outcome = await this.#sendOutgoing(state);
          attempts = outcome !== "conflict" ? 0 : attempts + 1;
          if (outcome === "advanced") {
            checked.add(candidate.localPath);
            if (candidate.intentId !== undefined) {
              scanCache = null;
            } else {
              const updatedHead = state.heads[candidate.fileId];
              if (updatedHead && updatedHead.digest !== null) {
                const key = foldPath(updatedHead.path);
                scanCache.index.byKey.set(key, { fileId: candidate.fileId, head: updatedHead });
                for (const prefix of ancestorPrefixes(key)) scanCache.index.ancestors.add(prefix);
              } else {
                scanCache = null;
              }
            }
            continue;
          }
          scanCache = null;
          const before = state.checkpoint?.revision ?? -1;
          await this.#catchUp(state, limits);
          if (outcome === "queued") checked.add(candidate.localPath);
          if (outcome === "conflict" || (state.checkpoint?.revision ?? -1) !== before + (outcome === "queued" ? 1 : 0)) checked.clear();
          if (outcome === "conflict" && attempts >= 4) throw new Error("Repeated vault revision conflicts");
        }
        await this.#save(state);
      } catch (error) {
        this.#cachedLimits = null;
        if (!(error instanceof Paused)) report(state, error instanceof IntegrityError ? "integrity" : "unavailable");
        this.#options.onEvent?.({ kind: "error", detail: error instanceof Error ? error.message : "Sync failed" });
        await this.#save(state);
        throw error;
      } finally {
        this.#options.onProgress?.(null);
      }
    });
  }

  #save(state: JournalState): Promise<void> {
    return this.#options.journal.save(state);
  }

  #pageSize(limits: VaultLimits): number {
    return Math.min(this.#options.pageSize ?? limits.maxPageSize, limits.maxPageSize);
  }

  #checkGeneration(state: JournalState, generation: string): boolean {
    if (state.checkpoint === null || state.checkpoint.generation === generation) return false;
    if (state.recoveryApproved !== generation) {
      state.recoveryRequested = generation;
      report(state, "recovery");
      throw new Paused("Vault generation changed and recovery must be confirmed");
    }
    return true;
  }

  #checkRevision(state: JournalState, generation: string, revision: number): void {
    if (state.checkpoint?.generation === generation && revision < state.checkpoint.revision) {
      report(state, "rollback");
      throw new Paused("Vault revision is older than the known checkpoint");
    }
  }

  async #catchUp(state: JournalState, limits: VaultLimits, retryOutgoing = false): Promise<void> {
    if (state.snapshot) await this.#snapshot(state, limits);
    for (;;) {
      let page: ChangePage;
      try {
        page = await this.#options.api.changes({ afterRevision: state.checkpoint?.revision ?? 0, limit: this.#pageSize(limits) });
      } catch (error) {
        if (!(error instanceof ApiError) || error.code !== "cursor_expired" || !error.snapshotCursor) throw error;
        await this.#newSnapshot(state, error.snapshotCursor, limits);
        continue;
      }
      if (this.#checkGeneration(state, page.generation)) {
        await this.#newSnapshot(state, null, limits);
        continue;
      }
      this.#checkRevision(state, page.generation, page.upperRevision);
      if (state.checkpoint === null) {
        state.checkpoint = { generation: page.generation, revision: 0 };
        await this.#save(state);
      }
      if (retryOutgoing && state.outgoing !== null) {
        retryOutgoing = false;
        await this.#sendOutgoing(state);
        continue;
      }
      const upper = page.upperRevision;
      const generation = page.generation;
      const startRev = state.checkpoint.revision;
      const totalToPull = Math.max(0, upper - startRev);
      for (;;) {
        const prefetched = new Map<string, PrefetchedVersion>();
        const canPrefetch = this.#options.interrupt === undefined && page.changes.length > 1;
        const schedulePrefetch = (fromIndex: number) => {
          if (!canPrefetch) return;
          const end = Math.min(page.changes.length, fromIndex + 4);
          for (let j = fromIndex; j < end; j++) {
            const upcoming = page.changes[j]!;
            if (prefetched.has(upcoming.versionId) || upcoming.kind === "delete" || upcoming.blobs.length === 0) continue;
            if (state.receipts[upcoming.operationId]) continue;
            prefetched.set(upcoming.versionId, this.#prefetchVersion(upcoming));
          }
        };
        for (let i = 0; i < page.changes.length; i++) {
          const change = page.changes[i]!;
          schedulePrefetch(i + 1);
          if (totalToPull > 1) {
            this.#options.onProgress?.({ phase: "pulling", done: Math.max(1, change.revision - startRev), total: totalToPull });
          }
          const pre = prefetched.get(change.versionId);
          prefetched.delete(change.versionId);
          await this.#acceptChange(state, change, generation, "change", false, pre);
        }
        if (page.nextCursor === null) {
          if (state.checkpoint.revision !== upper) throw new IntegrityError("Change traversal ended before its upper revision");
          return;
        }
        try {
          page = await this.#options.api.changes({ cursor: page.nextCursor });
        } catch (error) {
          if (!(error instanceof ApiError) || error.code !== "cursor_expired" || !error.snapshotCursor) throw error;
          await this.#newSnapshot(state, error.snapshotCursor, limits);
          break;
        }
        if (page.upperRevision !== upper || page.generation !== generation) throw new IntegrityError("Change traversal changed its bound or generation");
      }
    }
  }

  async #newSnapshot(state: JournalState, cursor: string | null, limits: VaultLimits): Promise<void> {
    state.snapshot = { cursor, identity: null, generation: null, revision: null, namespaceRevision: null, entries: [],
      nextIndex: 0, downloaded: false, recovery: false };
    await this.#save(state);
    await this.#snapshot(state, limits);
  }

  async #snapshot(state: JournalState, limits: VaultLimits): Promise<void> {
    const snapshot = state.snapshot;
    if (snapshot === null) return;
    while (!snapshot.downloaded) {
      let page;
      try {
        page = await this.#options.api.snapshot(snapshot.cursor, snapshot.identity === null ? this.#pageSize(limits) : undefined);
      } catch (error) {
        if (!(error instanceof ApiError) || error.code !== "cursor_expired") throw error;
        state.snapshot = null;
        await this.#save(state);
        return;
      }
      const recovery = this.#checkGeneration(state, page.generation);
      this.#checkRevision(state, page.generation, page.revision);
      if (snapshot.identity !== null && (page.snapshotId !== snapshot.identity || page.generation !== snapshot.generation ||
        page.revision !== snapshot.revision || page.namespaceRevision !== snapshot.namespaceRevision)) {
        throw new IntegrityError("Snapshot changed during pagination");
      }
      const known = new Set(snapshot.entries.map(({ fileId }) => fileId));
      const revisions = new Set(snapshot.entries.map(({ revision }) => revision));
      for (const version of page.files) {
        if (known.has(version.fileId) || revisions.has(version.revision)) throw new IntegrityError("Snapshot repeated a file identity or revision");
        await this.#options.crypto.authenticate(version);
        known.add(version.fileId);
        revisions.add(version.revision);
      }
      snapshot.recovery = recovery;
      snapshot.identity = page.snapshotId;
      snapshot.generation = page.generation;
      snapshot.revision = page.revision;
      snapshot.namespaceRevision = page.namespaceRevision;
      snapshot.entries.push(...page.files);
      snapshot.cursor = page.nextCursor;
      snapshot.downloaded = page.nextCursor === null;
      if (snapshot.downloaded) snapshot.entries.sort((left, right) => left.revision - right.revision);
      await this.#save(state);
    }
    try {
      await this.#applySnapshot(state, snapshot);
    } catch (error) {
      if (state.incoming === null && error instanceof ApiError && error.code === "not_found") {
        state.snapshot = null;
        await this.#save(state);
      }
      throw error;
    }
  }

  async #applySnapshot(state: JournalState, snapshot: PendingSnapshot): Promise<void> {
    if (snapshot.generation === null || snapshot.revision === null || snapshot.namespaceRevision === null) throw new IntegrityError("Incomplete snapshot state");
    const prefetched = new Map<string, PrefetchedVersion>();
    const canPrefetch = this.#options.interrupt === undefined && snapshot.entries.length > 1;
    while (snapshot.nextIndex < snapshot.entries.length) {
      const version = snapshot.entries[snapshot.nextIndex];
      if (!version) throw new IntegrityError("Missing snapshot entry");
      if (canPrefetch) {
        const end = Math.min(snapshot.entries.length, snapshot.nextIndex + 5);
        for (let j = snapshot.nextIndex + 1; j < end; j++) {
          const upcoming = snapshot.entries[j]!;
          if (prefetched.has(upcoming.versionId) || upcoming.kind === "delete" || upcoming.blobs.length === 0) continue;
          if (!snapshot.recovery && state.heads[upcoming.fileId]?.versionId === upcoming.versionId) continue;
          prefetched.set(upcoming.versionId, this.#prefetchVersion(upcoming));
        }
      }
      if (snapshot.entries.length > 1) {
        this.#options.onProgress?.({ phase: "pulling", done: snapshot.nextIndex + 1, total: snapshot.entries.length });
      }
      const pre = prefetched.get(version.versionId);
      prefetched.delete(version.versionId);
      await this.#acceptChange(state, version, snapshot.generation, "snapshot", snapshot.recovery, pre);
    }
    const identified = new Set(snapshot.entries.map(({ fileId }) => fileId));
    for (const [fileId, head] of Object.entries(state.heads)) {
      if (identified.has(fileId)) continue;
      if (head.digest !== null && !state.protectedFiles.includes(head.localPath)) state.protectedFiles.push(head.localPath);
      delete state.heads[fileId];
    }
    if (snapshot.recovery) {
      state.outgoing = null;
      state.receipts = {};
      state.intents = [];
    }
    state.namespaceRevision = snapshot.namespaceRevision;
    state.checkpoint = { generation: snapshot.generation, revision: snapshot.revision };
    state.snapshot = null;
    state.recoveryApproved = null;
    state.recoveryRequested = null;
    await this.#save(state);
  }

  async #prefetchVersion(version: VersionDescriptor): PrefetchedVersion {
    try {
      const authenticated = await this.#options.crypto.authenticate(version);
      if (this.#options.filter) {
        const decision = this.#options.filter.shouldSync(authenticated.path, version.kind === "delete" ? undefined : authenticated.plaintextBytes);
        if (!decision.allowed) return { ok: true, authenticated, bytes: null, filtered: true };
      }
      const bytes = await this.#download(version, authenticated);
      return { ok: true, authenticated, bytes, filtered: false };
    } catch (error) {
      return { ok: false, error };
    }
  }

  async #acceptChange(state: JournalState, version: VersionDescriptor, generation: string,
    mode: PendingIncoming["mode"], recovery: boolean, prefetched?: PrefetchedVersion): Promise<void> {
    const previous = state.heads[version.fileId];
    let authenticated: AuthenticatedVersion;
    let prefetchedBytes: Bytes | null | undefined;
    if (prefetched) {
      const settled = await prefetched;
      if (!settled.ok) throw settled.error;
      authenticated = settled.authenticated;
      if (!settled.filtered) prefetchedBytes = settled.bytes;
    } else {
      authenticated = await this.#options.crypto.authenticate(version);
    }
    if (mode === "change") {
      if (!state.checkpoint || version.revision !== state.checkpoint.revision + 1 || version.expectedFileRevision !== (previous?.revision ?? null)) {
        throw new IntegrityError("Change does not extend the recorded file and vault base");
      }
      const namespaceChange = version.kind === "create" || version.kind === "rename" || version.kind === "delete" ||
        (version.kind === "restore" && (previous?.digest === null || previous?.path !== authenticated.path));
      if (version.kind === "update" && (previous?.digest === null || previous?.path !== authenticated.path)) throw new IntegrityError("Content-only update changed a path");
      if (version.expectedNamespaceRevision !== (namespaceChange ? state.namespaceRevision : undefined) ||
          version.namespaceRevision !== state.namespaceRevision + Number(namespaceChange)) throw new IntegrityError("Change does not extend the recorded namespace base");
    } else if (!recovery && previous && (version.revision < previous.revision ||
        (version.revision === previous.revision && version.versionId !== previous.versionId))) {
      throw new IntegrityError("Snapshot rolled back a known file head");
    }
    const receipt = state.receipts[version.operationId];
    if (receipt && receipt.generation === generation && receipt.revision === version.revision && receipt.versionId === version.versionId && receipt.path === authenticated.path) {
      state.heads[version.fileId] = { path: receipt.path, localPath: receipt.localPath, digest: receipt.digest,
        versionId: version.versionId, revision: version.revision, held: false };
      delete state.receipts[version.operationId];
      this.#advance(state, version, generation, mode);
      await this.#save(state);
      return;
    }
    if (mode === "snapshot" && !recovery && previous?.versionId === version.versionId) {
      this.#advance(state, version, generation, mode);
      await this.#save(state);
      return;
    }
    if (this.#options.filter) {
      const decision = this.#options.filter.shouldSync(authenticated.path, version.kind === "delete" ? undefined : authenticated.plaintextBytes);
      if (!decision.allowed) {
        state.heads[version.fileId] = {
          path: authenticated.path,
          localPath: authenticated.path,
          digest: version.kind === "delete" ? null : "filtered",
          versionId: version.versionId,
          revision: version.revision,
          held: true,
        };
        this.#emitSkip(authenticated.path, decision.reason);
        this.#advance(state, version, generation, mode);
        await this.#save(state);
        return;
      }
    }
    const bytes = prefetchedBytes !== undefined ? prefetchedBytes : await this.#download(version, authenticated);
    state.incoming = { bytes, version, generation, path: authenticated.path, digest: bytes === null ? null : await contentDigest(bytes),
      mode, recovery, previousBytes: [], conflicts: [], resolution: null };
    await this.#save(state);
    this.#options.interrupt?.("after_staging");
    await this.#resumeIncoming(state);
  }

  #download(version: VersionDescriptor, authenticated: Awaited<ReturnType<VaultCrypto["authenticate"]>>): Promise<Bytes | null> {
    return authenticated.download((id) => {
      const reference = version.blobs.find((candidate) => candidate.id === id);
      if (!reference) throw new IntegrityError("Missing authenticated chunk reference");
      return this.#options.api.download(id, reference.ciphertextBytes);
    });
  }

  async #resumeIncoming(state: JournalState): Promise<void> {
    const entry = state.incoming;
    if (!entry) return;
    const restored = await this.#options.crypto.authenticate(entry.version);
    if (restored.path !== entry.path || restored.plaintextBytes !== (entry.bytes?.length ?? 0) ||
      (entry.bytes === null) !== (entry.version.kind === "delete") || (entry.bytes === null ? null : await contentDigest(entry.bytes)) !== entry.digest) {
      throw new IntegrityError("Staged incoming journal data is inconsistent");
    }
    const previousHead = state.heads[entry.version.fileId];
    const previousLocalPath = previousHead?.localPath;
    if (entry.resolution === null) {
      const tryAutoMerge = this.#options.autoMergeText?.() && previousHead && previousHead.digest !== null && isAutoMergeablePath(entry.path)
        ? async (path: string, localBytes: Bytes, remoteBytes: Bytes): Promise<Bytes | null> => {
            try {
              const utf8 = new TextDecoder("utf-8", { fatal: true });
              const localText = utf8.decode(localBytes);
              const remoteText = utf8.decode(remoteBytes);
              const base = await this.#fetchVersionBytes(state, entry.version.fileId, previousHead.revision);
              if (!base) return null;
              const baseText = utf8.decode(base.bytes);
              const outcome = merge3(baseText, localText, remoteText);
              if (outcome.kind !== "merged") return null;
              this.#options.onEvent?.({ kind: "info", path, detail: "auto-merged" });
              return new TextEncoder().encode(outcome.text);
            } catch {
              return null;
            }
          }
        : undefined;
      const apply = new IncomingApply(
        this.#options.vault,
        state,
        () => this.#save(state),
        (point) => this.#options.interrupt?.(point),
        tryAutoMerge,
      );
      entry.resolution = await apply.apply(entry);
      await this.#save(state);
    }
    this.#options.interrupt?.("before_checkpoint");
    state.heads[entry.version.fileId] = entry.resolution;
    if (entry.conflicts.length > 0) {
      for (const conflict of entry.conflicts) {
        this.#options.onEvent?.({ kind: "conflict", path: conflict.path, detail: conflict.purpose });
      }
    }
    if (entry.version.kind === "delete") {
      this.#options.onEvent?.({ kind: "delete", path: entry.path, detail: "remote" });
    } else if (entry.version.kind === "rename") {
      this.#options.onEvent?.({ kind: "rename", path: entry.path, detail: previousLocalPath ? `from ${previousLocalPath}` : "remote" });
    } else {
      this.#options.onEvent?.({ kind: "download", path: entry.resolution.localPath, ...(entry.bytes ? { bytes: entry.bytes.byteLength } : {}) });
    }
    this.markDirty(entry.path);
    this.markDirty(entry.resolution.localPath);
    if (previousLocalPath !== undefined) this.markDirty(previousLocalPath);
    this.#advance(state, entry.version, entry.generation, entry.mode);
    state.incoming = null;
    await this.#save(state);
  }

  #advance(state: JournalState, version: VersionDescriptor, generation: string, mode: PendingIncoming["mode"]): void {
    if (mode === "snapshot") {
      if (!state.snapshot) throw new IntegrityError("Missing snapshot checkpoint context");
      state.snapshot.nextIndex++;
    } else {
      state.checkpoint = { generation, revision: version.revision };
      state.namespaceRevision = version.namespaceRevision;
    }
  }

  async #localNames(state: JournalState): Promise<Map<string, LocalName>> {
    const groups = new Map<string, LocalName[]>();
    for (const localPath of await this.#options.vault.list()) {
      const portable = this.#options.paths.inspect(localPath);
      if (portable.kind === "invalid") report(state, "unsupported", [localPath]);
      if (portable.kind !== "included") continue;
      if (this.#options.filter) {
        const decision = this.#options.filter.shouldSync(portable.path);
        if (!decision.allowed) {
          this.#emitSkip(portable.path, decision.reason);
          continue;
        }
      }
      const entry = { localPath, path: portable.path, key: portable.key };
      const group = groups.get(entry.key);
      if (group) group.push(entry);
      else groups.set(entry.key, [entry]);
    }
    const collided = new Set<string>();
    for (const [key, group] of groups) {
      if (group.length > 1) {
        collided.add(key);
        report(state, "collision", group.map(({ localPath }) => localPath));
      }
      for (const parent of ancestorPrefixes(key)) {
        const parentGroup = groups.get(parent);
        if (!parentGroup) continue;
        collided.add(key);
        collided.add(parent);
        report(state, "collision", [...group, ...parentGroup].map(({ localPath }) => localPath));
      }
    }
    return new Map(Array.from(groups).filter(([key]) => !collided.has(key)).map(([, group]) => [group[0]!.localPath, group[0]!]));
  }

  #indexHeads(state: JournalState): HeadIndex {
    const byKey = new Map<string, { fileId: string; head: Head }>();
    const ancestors = new Set<string>();
    for (const [fileId, head] of Object.entries(state.heads)) {
      if (head.digest === null) continue;
      const key = foldPath(head.path);
      byKey.set(key, { fileId, head });
      for (const prefix of ancestorPrefixes(key)) ancestors.add(prefix);
    }
    return { byKey, ancestors };
  }

  #clashes(state: JournalState, path: string, targetFileId: string | undefined, index?: HeadIndex): string[] {
    const key = foldPath(path);
    if (index) {
      const hits: string[] = [];
      const exact = index.byKey.get(key);
      if (exact && exact.fileId !== targetFileId) hits.push(exact.head.path);
      for (const prefix of ancestorPrefixes(key)) {
        const ancestor = index.byKey.get(prefix);
        if (ancestor && ancestor.fileId !== targetFileId) hits.push(ancestor.head.path);
      }
      if (!index.ancestors.has(key)) return hits;
    }
    return Object.entries(state.heads).filter(([fileId, head]) => fileId !== targetFileId && head.digest !== null && pathsOverlap(key, foldPath(head.path)))
      .map(([, head]) => head.path);
  }

  async #candidate(state: JournalState, limits: VaultLimits, checked: Set<string>, fullScan: boolean, scanCache?: UploadScanCache): Promise<Candidate | null> {
    if (!state.checkpoint) throw new IntegrityError("Outbound work requires a verified vault checkpoint");
    const names = scanCache?.names ?? await this.#localNames(state);
    const index = scanCache?.index ?? this.#indexHeads(state);
    for (const intent of state.intents) {
      const result = await this.#candidateFromIntent(state, names, intent, limits, index);
      if (result) return result;
      state.intents = state.intents.filter(({ id }) => id !== intent.id);
    }
    const protectedSet = new Set(state.protectedFiles);
    const ordered: LocalName[] = [];
    if (this.#dirty.size > 0) {
      for (const dirtyPath of this.#dirty) {
        const entry = names.get(dirtyPath);
        if (entry && !checked.has(dirtyPath)) ordered.push(entry);
      }
    }
    for (const item of names.values()) {
      if (this.#dirty.has(item.localPath)) continue;
      ordered.push(item);
    }
    for (const { localPath, path, key } of ordered) {
      if (checked.has(localPath) || protectedSet.has(localPath)) continue;
      const entry = index.byKey.get(key);
      const head = entry?.head;
      if (head?.held) {
        checked.add(localPath);
        continue;
      }
      if (head && (head.path !== path || head.localPath !== localPath)) {
        report(state, "collision", [localPath, head.localPath]);
        checked.add(localPath);
        continue;
      }
      const clashes = this.#clashes(state, path, entry?.fileId, index);
      if (clashes.length > 0) {
        report(state, "collision", [localPath, ...clashes]);
        checked.add(localPath);
        continue;
      }
      if (!fullScan && head && !this.#dirty.has(localPath) && this.#options.vault.stat) {
        const cached = this.#statCache.get(localPath);
        if (cached && cached.digest === head.digest) {
          const current = await this.#options.vault.stat(localPath);
          if (current && current.size === cached.size && current.mtimeMs === cached.mtimeMs) {
            checked.add(localPath);
            continue;
          }
        }
      }
      const observed = await this.#observeCandidate(state, localPath, limits);
      if (!observed || observed.digest === head?.digest) {
        checked.add(localPath);
        continue;
      }
      return { ...observed, path, localPath, fileId: entry?.fileId ?? crypto.randomUUID(),
        ...(head === undefined ? { input: { kind: "create" } } : { input: { kind: "update" }, head }) };
    }
    return null;
  }

  async #observeCandidate(state: JournalState, path: string, limits: VaultLimits) {
    const before = this.#options.vault.stat ? await this.#options.vault.stat(path) : null;
    const size = before?.size ?? await this.#options.vault.size?.(path) ?? 0;
    if (this.#options.filter) {
      const decision = this.#options.filter.shouldSync(path, size);
      if (!decision.allowed) {
        this.#emitSkip(path, decision.reason);
        return null;
      }
    }
    if (size > limits.maxPlaintextFileBytes) {
      report(state, "unsupported", [path]);
      return null;
    }
    const observation = await observeFile(this.#options.vault, path);
    if (observation && this.#options.filter) {
      const decision = this.#options.filter.shouldSync(path, observation.bytes.byteLength);
      if (!decision.allowed) {
        this.#emitSkip(path, decision.reason);
        return null;
      }
    }
    if (observation && observation.bytes.byteLength > limits.maxPlaintextFileBytes) {
      report(state, "unsupported", [path]);
      return null;
    }
    if (observation && before && this.#options.vault.stat) {
      const after = await this.#options.vault.stat(path);
      if (after && after.size === before.size && after.mtimeMs === before.mtimeMs && after.size === observation.bytes.byteLength) {
        this.#statCache.set(path, { size: after.size, mtimeMs: after.mtimeMs, digest: observation.digest });
        this.#dirty.delete(path);
      } else {
        this.#statCache.delete(path);
      }
    } else if (!observation) {
      this.#statCache.delete(path);
      this.#dirty.delete(path);
    }
    return observation;
  }

  async #candidateFromIntent(state: JournalState, names: Map<string, LocalName>, intent: FileIntent, limits: VaultLimits, index: HeadIndex): Promise<Candidate | null> {
    const head = state.heads[intent.fileId];
    if (!head || head.revision !== intent.revision || (intent.kind !== "restore" && (head.digest === null || head.held))) return null;
    const context = { head, fileId: intent.fileId, intentId: intent.id, path: head.path, localPath: head.localPath };
    if (intent.kind === "delete") return { ...context, input: { kind: "delete" }, bytes: null, digest: null };
    if (intent.kind === "restore") {
      const target = this.#options.paths.inspect(intent.destination ?? head.path);
      if (target.kind !== "included") return null;
      const clashes = this.#clashes(state, target.path, intent.fileId, index);
      if (clashes.length > 0) {
        report(state, "collision", [target.path, ...clashes]);
        return null;
      }
      let cursor: string | null = null;
      do {
        const page = await this.#options.api.versions(intent.fileId, cursor);
        if (page.generation !== state.checkpoint?.generation) throw new IntegrityError("Version history has a different generation");
        if (page.versions.some(({ fileId }) => fileId !== intent.fileId)) throw new IntegrityError("Version history contains an unrelated file");
        const original = page.versions.find(({ revision }) => revision === intent.fromRevision);
        if (original) {
          const authenticated = await this.#options.crypto.authenticate(original);
          const bytes = await this.#download(original, authenticated);
          if (bytes === null) return null;
          return { ...context, path: target.path, localPath: target.path === head.path ? head.localPath : target.path,
            input: { kind: "restore", fromRevision: original.revision }, bytes, digest: await contentDigest(bytes) };
        }
        cursor = page.nextCursor;
      } while (cursor !== null);
      report(state, "unavailable", [head.localPath]);
      return null;
    }
    const destination = names.get(intent.destination);
    if (!destination) return null;
    const clashes = this.#clashes(state, destination.path, intent.fileId, index);
    if (clashes.length > 0) {
      report(state, "collision", [destination.localPath, ...clashes]);
      return null;
    }
    const observation = await this.#observeCandidate(state, destination.localPath, limits);
    if (!observation) return null;
    return { ...context, path: destination.path, localPath: destination.localPath, input: { kind: "rename" }, bytes: observation.bytes, digest: observation.digest };
  }

  async #stageOutgoing(state: JournalState, candidate: Candidate, limits: VaultLimits): Promise<void> {
    if (!state.checkpoint || state.outgoing) throw new IntegrityError("Outgoing work cannot replace a pending operation");
    const fields = { fileId: candidate.fileId, versionId: crypto.randomUUID(), operationId: crypto.randomUUID(), issuedAtMs: (this.#options.now ?? Date.now)() };
    const expectedNamespaceRevision = state.namespaceRevision;
    const expectedFileRevision = candidate.head?.revision ?? null;
    let input: OperationInput;
    if (candidate.input.kind === "create") input = { ...fields, kind: "create", expectedFileRevision: null, expectedNamespaceRevision };
    else {
      if (expectedFileRevision === null) throw new IntegrityError("A file mutation requires a verified file base");
      const verified = { ...fields, expectedFileRevision };
      switch (candidate.input.kind) {
        case "update": input = { ...verified, kind: "update" }; break;
        case "delete": input = { ...verified, kind: "delete", expectedNamespaceRevision }; break;
        case "rename": input = { ...verified, kind: "rename", expectedNamespaceRevision }; break;
        case "restore": input = { ...verified, kind: "restore", restoredFromRevision: candidate.input.fromRevision,
          ...(candidate.head?.digest === null || candidate.head?.path !== candidate.path ? { expectedNamespaceRevision } : {}) }; break;
      }
    }
    const sealed = await this.#options.crypto.seal(input, candidate.path, candidate.bytes, limits);
    state.outgoing = { ...sealed, generation: state.checkpoint.generation, path: candidate.path, localPath: candidate.localPath,
      digest: candidate.digest, ...(candidate.intentId === undefined ? {} : { intentId: candidate.intentId }) };
    await this.#save(state);
  }

  async #sendOutgoing(state: JournalState): Promise<"advanced" | "queued" | "conflict"> {
    const work = state.outgoing;
    if (!work) return "advanced";
    if (work.generation !== state.checkpoint?.generation) throw new IntegrityError("Outgoing work belongs to a different generation");
    let result;
    try {
      await mapConcurrent(work.chunks, 4, async ({ id, bytes }) => {
        await this.#options.api.upload(id, bytes);
      });
      result = await this.#options.api.commit(work.request);
    } catch (error) {
      if (!(error instanceof ApiError) || !["revision_conflict", "name_conflict", "stale_operation"].includes(error.code)) throw error;
      state.outgoing = null;
      await this.#save(state);
      return "conflict";
    }
    const { revision, namespaceRevision, committedAtMs: _committedAt, ...commit } = result.version;
    if (result.generation !== work.generation || canonicalCommit(parseCommitRequest(commit)) !== canonicalCommit(work.request)) {
      throw new IntegrityError("Commit outcome does not match the pending request");
    }
    let outcome: "advanced" | "queued" = "queued";
    if (work.request.kind !== "restore" && revision === state.checkpoint.revision + 1) {
      const namespaceChanged = work.request.kind === "create" || work.request.kind === "rename" || work.request.kind === "delete";
      if (namespaceRevision !== state.namespaceRevision + Number(namespaceChanged)) {
        throw new IntegrityError("Commit outcome does not extend the recorded namespace base");
      }
      state.heads[work.request.fileId] = {
        path: work.path, localPath: work.localPath, digest: work.digest,
        versionId: work.request.versionId, revision, held: false,
      };
      state.checkpoint = { generation: result.generation, revision };
      state.namespaceRevision = namespaceRevision;
      outcome = "advanced";
    } else if (work.request.kind !== "restore" && revision > state.checkpoint.revision) {
      state.receipts[work.request.operationId] = { versionId: work.request.versionId, fileId: work.request.fileId, revision,
        generation: result.generation, path: work.path, localPath: work.localPath, digest: work.digest };
    }
    if (work.intentId !== undefined) state.intents = state.intents.filter(({ id }) => id !== work.intentId);
    const totalBytes = work.chunks.reduce((sum, chunk) => sum + chunk.bytes.byteLength, 0);
    if (work.request.kind === "delete") {
      this.#options.onEvent?.({ kind: "delete", path: work.path, detail: "local" });
    } else if (work.request.kind === "rename") {
      this.#options.onEvent?.({ kind: "rename", path: work.path, detail: "local" });
    } else if (work.request.kind === "restore") {
      this.#options.onEvent?.({ kind: "restore", path: work.path, detail: `rev ${work.request.restoredFromRevision}` });
    } else {
      this.#options.onEvent?.({ kind: "upload", path: work.path, bytes: totalBytes });
    }
    state.outgoing = null;
    await this.#save(state);
    return outcome;
  }
}
