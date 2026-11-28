import type { SyncPace } from "./key-wrap.ts";
import type { EffectivePace } from "./scheduler.ts";

export interface DecryptedVaultChoice {
  vaultId: string;
  name: string | null;
  revision: number;
  blobBytes: number;
  isPrimary: boolean;
}

export interface PendingVaultBind {
  origin: string;
  localVaultName: string;
  deviceName: string;
  primaryVaultId: string;
  matchedVault: DecryptedVaultChoice | null;
  preferredVault: DecryptedVaultChoice | null;
  vaults: DecryptedVaultChoice[];
  confirm(choice: { kind: "existing"; vaultId: string; name: string } | { kind: "create"; name: string }): Promise<void>;
  cancel(): void;
}

export interface VaultStorageSummary {
  vaultId: string;
  revision: number;
  blobBytes: number;
  quotaBytes: number;
}

export interface ConflictPair {
  originalPath: string;
  conflictPath: string;
}

export interface VaultHealthReport {
  localFileCount: number;
  syncedCount: number;
  deletedCount: number;
  filteredCount: number;
  heldCount: number;
  missingCount: number;
  conflictCount: number;
  checkpointRevision: number | null;
  remoteRevision: number | null;
  blobBytes: number | null;
  quotaBytes: number | null;
  liveConnected: boolean;
  activePeers: number;
  syncPace: SyncPace;
  effectivePace: EffectivePace;
  autoMergeEnabled: boolean;
  liveCursorsEnabled: boolean;
}
