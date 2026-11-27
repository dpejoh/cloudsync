import type { FakeClock } from "./protocol.ts";

export interface FileObservation {
  path: string;
  bytes: Uint8Array;
}

export interface Checkpoint {
  generation: string;
  revision: number;
}

export interface ClientIssue {
  kind: "conflict" | "collision" | "unsupported" | "unavailable" | "integrity" | "rollback" | "recovery";
  paths: readonly string[];
}

export interface TestDevice {
  write(path: string, bytes: Uint8Array, options?: { mtime?: number; emitEvent?: boolean }): Promise<void>;
  rename(path: string, destination: string): Promise<void>;
  remove(path: string, options?: { emitEvent?: boolean }): Promise<void>;
  restore(path: string, revision: number): Promise<void>;
  confirmRecovery(): Promise<void>;
  sync(): Promise<void>;
  restart(): Promise<void>;
  files(): Promise<FileObservation[]>;
  issues(): Promise<ClientIssue[]>;
  checkpoint(): Promise<Checkpoint | null>;
  pendingLocalApply(): Promise<boolean>;
  omitFromNextListing(paths: readonly string[]): void;
  beforeReplacement(action: () => Promise<void>): void;
  beforeConflictWrite(action: (path: string) => Promise<void>): void;
  setSafeReplacement(available: boolean): void;
  interruptNextApply(point: "after_staging" | "during_replacement" | "before_checkpoint", occurrence?: number): void;
  tamperNextIncoming(kind: "corrupt_chunk" | "swap_chunks" | "alter_path_tag" | "forge_tombstone" | "malformed_change_page" |
    "unavailable_changes" | "corrupt_snapshot_descriptor" | "lose_commit_response"): void;
}

export interface ClientFixture {
  addDevice(): Promise<TestDevice>;
  history(): Promise<readonly { path: string; fileId: string; revision: number; kind: string }[]>;
  remoteRevision(): Promise<number>;
  backup(): Promise<unknown>;
  restoreBackup(backup: unknown, generation: "same" | "new"): Promise<void>;
  close(): Promise<void>;
}

export type OpenClients = (options: { clock: FakeClock; pageSize?: number }) => Promise<ClientFixture>;
