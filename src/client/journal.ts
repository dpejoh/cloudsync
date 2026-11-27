import type { VersionDescriptor } from "../protocol/v1.ts";
import { isId } from "../protocol/validation.ts";
import { IntegrityError, base64url, fromBase64url } from "./crypto.ts";
import type { SealedOperation } from "./crypto.ts";

export type Bytes = Uint8Array<ArrayBuffer>;

export interface Checkpoint {
  generation: string;
  revision: number;
}

export interface SyncIssue {
  kind: "conflict" | "collision" | "unsupported" | "unavailable" | "integrity" | "rollback" | "recovery";
  paths: string[];
  detail?: "unsafe_replacement" | "unsafe_removal";
}

export interface Head {
  path: string;
  localPath: string;
  digest: string | null;
  versionId: string;
  revision: number;
  held: boolean;
}

export interface ObservedFile {
  path: string;
  digest: string;
  bytes: Bytes;
}

type IntentFields = { id: string; fileId: string; revision: number; path: string };
export type FileIntent = IntentFields & (
  | { kind: "delete" }
  | { kind: "rename"; destination: string }
  | { kind: "restore"; fromRevision: number; destination?: string }
);

export interface PendingOutgoing extends SealedOperation {
  generation: string;
  path: string;
  localPath: string;
  digest: string | null;
  intentId?: string;
}

export interface Receipt {
  generation: string;
  fileId: string;
  versionId: string;
  revision: number;
  path: string;
  localPath: string;
  digest: string | null;
}

export interface PendingIncoming {
  version: VersionDescriptor;
  generation: string;
  path: string;
  bytes: Bytes | null;
  digest: string | null;
  mode: "change" | "snapshot";
  recovery: boolean;
  previousBytes: ObservedFile[];
  conflicts: { purpose: string; path: string; digest: string; attempt: number; written: boolean }[];
  resolution: Head | null;
}

export interface PendingSnapshot {
  cursor: string | null;
  identity: string | null;
  generation: string | null;
  revision: number | null;
  namespaceRevision: number | null;
  entries: VersionDescriptor[];
  nextIndex: number;
  downloaded: boolean;
  recovery: boolean;
}

export interface JournalState {
  format: 1;
  checkpoint: Checkpoint | null;
  namespaceRevision: number;
  heads: Record<string, Head>;
  intents: FileIntent[];
  outgoing: PendingOutgoing | null;
  incoming: PendingIncoming | null;
  snapshot: PendingSnapshot | null;
  receipts: Record<string, Receipt>;
  issueList: SyncIssue[];
  protectedFiles: string[];
  recoveryRequested: string | null;
  recoveryApproved: string | null;
}

export interface JournalStorage {
  read(): Promise<Bytes | null>;
  replace(bytes: Bytes): Promise<void>;
  readBlob?(id: string): Promise<Bytes | null>;
  writeBlob?(id: string, bytes: Bytes): Promise<void>;
  pruneBlobs?(keep: ReadonlySet<string>): Promise<void>;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });
const inlineBlobLimit = 4096;

function fresh(): JournalState {
  return { format: 1, checkpoint: null, namespaceRevision: 0, heads: {}, intents: [], outgoing: null,
    incoming: null, snapshot: null, receipts: {}, issueList: [], protectedFiles: [], recoveryRequested: null, recoveryApproved: null };
}

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isRevision(value: unknown): boolean {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function replaceBlobRefs(value: unknown, loaded: Map<string, Bytes>): unknown {
  if (Array.isArray(value)) {
    for (let index = 0; index < value.length; index++) value[index] = replaceBlobRefs(value[index], loaded);
    return value;
  }
  if (!record(value)) return value;
  if (typeof value.$blob === "string" && Object.keys(value).length === 1) {
    const bytes = loaded.get(value.$blob);
    if (!bytes) throw new IntegrityError("Missing referenced journal blob");
    return bytes;
  }
  for (const [key, child] of Object.entries(value)) value[key] = replaceBlobRefs(child, loaded);
  return value;
}

export class DurableJournal {
  readonly #storage: JournalStorage;
  readonly #blobIds = new WeakMap<Bytes, string>();
  readonly #persisted = new Set<string>();
  #cached: JournalState | null = null;
  #lastSerialized: string | null = null;
  #prunedClean = false;

  constructor(storage: JournalStorage) {
    this.#storage = storage;
  }

  async read(): Promise<JournalState> {
    if (this.#cached !== null) return structuredClone(this.#cached);
    const bytes = await this.#storage.read();
    if (bytes === null) {
      this.#lastSerialized = null;
      return fresh();
    }
    try {
      const rawText = decoder.decode(bytes);
      const referenced = new Set<string>();
      const parsed: unknown = JSON.parse(rawText, (_key, value: unknown) => {
        if (record(value) && typeof value.$bytes === "string" && Object.keys(value).length === 1) return fromBase64url(value.$bytes);
        if (record(value) && typeof value.$blob === "string" && Object.keys(value).length === 1) {
          if (!isId(value.$blob)) throw new IntegrityError("Invalid journal blob reference");
          referenced.add(value.$blob);
        }
        return value;
      });
      let state = parsed;
      if (referenced.size > 0) {
        if (!this.#storage.readBlob) throw new IntegrityError("Journal storage does not support blob references");
        const loaded = new Map<string, Bytes>();
        for (const id of referenced) {
          const blob = await this.#storage.readBlob(id);
          if (blob === null) throw new IntegrityError("Referenced journal blob is missing");
          loaded.set(id, blob);
          this.#blobIds.set(blob, id);
          this.#persisted.add(id);
        }
        state = replaceBlobRefs(parsed, loaded);
      }
      if (!record(state) || state.format !== 1 || !isRevision(state.namespaceRevision) ||
          (state.checkpoint !== null && (!record(state.checkpoint) || !isId(state.checkpoint.generation) || !isRevision(state.checkpoint.revision))) ||
          !record(state.heads) || !Array.isArray(state.intents) || !record(state.receipts) || !Array.isArray(state.issueList) ||
          !Array.isArray(state.protectedFiles) || (state.outgoing !== null && !record(state.outgoing)) ||
          (state.incoming !== null && !record(state.incoming)) || (state.snapshot !== null && !record(state.snapshot)) ||
          (state.recoveryRequested !== null && !isId(state.recoveryRequested)) ||
          (state.recoveryApproved !== null && !isId(state.recoveryApproved))) throw new IntegrityError("Invalid journal state");
      const validated = state as unknown as JournalState;
      this.#lastSerialized = rawText;
      this.#cached = structuredClone(validated);
      return validated;
    } catch (cause) {
      if (cause instanceof IntegrityError) throw cause;
      throw new IntegrityError("The local journal is unreadable", cause);
    }
  }

  async save(state: JournalState): Promise<void> {
    const useBlobs = typeof this.#storage.writeBlob === "function";
    const pending: { id: string; bytes: Bytes }[] = [];
    const referenced = new Set<string>();
    const serialized = JSON.stringify(state, (_key, value: unknown) => {
      if (!(value instanceof Uint8Array)) return value;
      const bytes = value as Bytes;
      if (useBlobs && bytes.byteLength > inlineBlobLimit) {
        let id = this.#blobIds.get(bytes);
        if (id === undefined) {
          id = crypto.randomUUID();
          this.#blobIds.set(bytes, id);
        }
        referenced.add(id);
        if (!this.#persisted.has(id)) pending.push({ id, bytes });
        return { $blob: id };
      }
      return { $bytes: base64url(bytes) };
    });
    if (pending.length === 0 && serialized === this.#lastSerialized && (this.#prunedClean || !this.#storage.pruneBlobs)) {
      this.#cached = structuredClone(state);
      return;
    }
    try {
      if (this.#storage.writeBlob && pending.length > 0) {
        this.#prunedClean = false;
        for (const { id, bytes } of pending) {
          await this.#storage.writeBlob(id, bytes);
          this.#persisted.add(id);
        }
      }
      await this.#storage.replace(encoder.encode(serialized));
      this.#lastSerialized = serialized;
      this.#cached = structuredClone(state);
    } catch (error) {
      this.#cached = null;
      this.#lastSerialized = null;
      throw error;
    }
    if (this.#storage.pruneBlobs && (!this.#prunedClean || this.#persisted.size > 0 || referenced.size > 0)) {
      try {
        await this.#storage.pruneBlobs(referenced);
        for (const id of [...this.#persisted]) {
          if (!referenced.has(id)) this.#persisted.delete(id);
        }
        this.#prunedClean = referenced.size === 0 && this.#persisted.size === 0;
      } catch {
        // Metadata is already committed; orphaned blobs will be pruned on the next save.
      }
    }
  }
}

export function report(state: JournalState, kind: SyncIssue["kind"], paths: string[] = [], detail?: SyncIssue["detail"]): void {
  const candidates = [...new Set(paths)].sort();
  if (!state.issueList.some((entry) => entry.kind === kind && entry.detail === detail && JSON.stringify(entry.paths) === JSON.stringify(candidates))) {
    state.issueList.push({ kind, paths: candidates, ...(detail === undefined ? {} : { detail }) });
  }
}
