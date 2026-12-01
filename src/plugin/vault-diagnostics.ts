import { TFile } from "obsidian";
import type { App } from "obsidian";
import type { VaultApi } from "../client/api.ts";
import type { DurableJournal } from "../client/journal.ts";
import { merge3 } from "../client/merge.ts";
import type { Reconciler } from "../client/reconcile.ts";
import type { SyncPace } from "./key-wrap.ts";
import type { ObsidianVault } from "./obsidian-vault.ts";
import type { EffectivePace } from "./scheduler.ts";
import type { ConflictPair, VaultHealthReport, VaultStorageSummary } from "./types.ts";

export async function getVaultStorageSummary(
  api: VaultApi,
  primaryApi: VaultApi,
  vaultId: string,
): Promise<VaultStorageSummary | null> {
  try {
    const [limits, { vaults }] = await Promise.all([api.limits(), primaryApi.listVaults()]);
    const match = vaults.find((v) => v.vaultId === vaultId);
    if (!match) return null;
    return {
      vaultId: match.vaultId,
      revision: match.revision,
      blobBytes: match.blobBytes,
      quotaBytes: limits.maxVaultCiphertextBytes,
    };
  } catch {
    return null;
  }
}

export async function listVaultConflicts(
  journal: DurableJournal,
  localExists: (path: string) => Promise<boolean>,
): Promise<ConflictPair[]> {
  const state = await journal.read();
  const pairs: ConflictPair[] = [];
  const seen = new Set<string>();
  for (const issue of state.issueList) {
    if (issue.kind !== "conflict" || issue.paths.length !== 2) continue;
    const conflictCopy = issue.paths.find((p) => p.includes(" (CloudSync conflict "));
    const original = issue.paths.find((p) => p !== conflictCopy);
    if (!conflictCopy || !original || seen.has(conflictCopy)) continue;
    if (await localExists(original) && await localExists(conflictCopy)) {
      seen.add(conflictCopy);
      pairs.push({ originalPath: original, conflictPath: conflictCopy });
    }
  }
  return pairs;
}

export async function resolveVaultConflict(
  app: App,
  originalPath: string,
  conflictPath: string,
  resolution: "keep-current" | "use-conflict" | "combine",
  onSyncAfter: () => Promise<void>,
): Promise<void> {
  const originalFile = app.vault.getAbstractFileByPath(originalPath);
  const conflictFile = app.vault.getAbstractFileByPath(conflictPath);
  if (!(originalFile instanceof TFile) || !(conflictFile instanceof TFile)) {
    throw new Error("One of the conflict files no longer exists locally");
  }

  if (resolution === "use-conflict") {
    const bytes = await app.vault.readBinary(conflictFile);
    await app.vault.modifyBinary(originalFile, bytes);
  } else if (resolution === "combine") {
    const currentText = await app.vault.read(originalFile);
    const conflictText = await app.vault.read(conflictFile);
    const outcome = merge3("", currentText, conflictText, { local: "Current", remote: "Conflict Copy" });
    const combined = outcome.kind === "merged" ? outcome.text : outcome.markedText;
    await app.vault.modify(originalFile, combined);
  }

  await app.vault.trash(conflictFile, false);
  await onSyncAfter();

  if (resolution === "combine") {
    const leaf = app.workspace.getLeaf(false);
    await leaf.openFile(originalFile);
  }
}

export async function openFilesSideBySide(app: App, leftPath: string, rightPath: string): Promise<void> {
  const leftFile = app.vault.getAbstractFileByPath(leftPath);
  const rightFile = app.vault.getAbstractFileByPath(rightPath);
  if (leftFile instanceof TFile) {
    await app.workspace.getLeaf(false).openFile(leftFile);
  }
  if (rightFile instanceof TFile) {
    await app.workspace.getLeaf("split").openFile(rightFile);
  }
}

export async function buildVaultHealthReport(params: {
  journal: DurableJournal;
  engine: Reconciler;
  vaultAdapter: ObsidianVault;
  localExists: (path: string) => Promise<boolean>;
  storagePromise: Promise<VaultStorageSummary | null>;
  liveConnected: boolean;
  activePeers: number;
  syncPace: SyncPace;
  effectivePace: EffectivePace;
  autoMergeEnabled: boolean;
  liveCursorsEnabled: boolean;
}): Promise<VaultHealthReport> {
  const [state, missing, conflicts, storage, localFiles] = await Promise.all([
    params.journal.read(),
    params.engine.missingLocalFiles(),
    listVaultConflicts(params.journal, params.localExists),
    params.storagePromise,
    params.vaultAdapter.list(),
  ]);
  let syncedCount = 0;
  let deletedCount = 0;
  let filteredCount = 0;
  let heldCount = 0;
  for (const head of Object.values(state.heads)) {
    if (head.digest === null) deletedCount++;
    else if (head.digest === "filtered") filteredCount++;
    else if (head.held) heldCount++;
    else syncedCount++;
  }
  return {
    localFileCount: localFiles.length,
    syncedCount,
    deletedCount,
    filteredCount,
    heldCount,
    missingCount: missing.length,
    conflictCount: conflicts.length,
    checkpointRevision: state.checkpoint?.revision ?? null,
    remoteRevision: storage?.revision ?? null,
    blobBytes: storage?.blobBytes ?? null,
    quotaBytes: storage?.quotaBytes ?? null,
    liveConnected: params.liveConnected,
    activePeers: params.activePeers,
    syncPace: params.syncPace,
    effectivePace: params.effectivePace,
    autoMergeEnabled: params.autoMergeEnabled,
    liveCursorsEnabled: params.liveCursorsEnabled,
  };
}
