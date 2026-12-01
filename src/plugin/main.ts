import { FileSystemAdapter, MarkdownView, Notice, Platform, Plugin, TFile, requestUrl } from "obsidian";
import type { EditorView } from "@codemirror/view";
import {
  ApiError, VaultApi, fetchAuthParams, fetchRecoveryKey, listAccountDevices, loginWithPassword,
  recoverAccountPassword, redeemDevice, revokeAccountDevice,
} from "../client/api.ts";
import type { VaultTransport } from "../client/api.ts";
import { IntegrityError, VaultCrypto } from "../client/crypto.ts";
import { SyncFilter, normalizeExcludedFolders } from "../client/filter.ts";
import { DurableJournal } from "../client/journal.ts";
import type { Bytes } from "../client/journal.ts";
import { merge3 } from "../client/merge.ts";
import { PortablePaths } from "../client/paths.ts";
import { Reconciler } from "../client/reconcile.ts";
import type { DeletedFileEntry, SyncProgress } from "../client/reconcile.ts";
import type { AuthParamsResponse, AuthTotpBeginResponse, Device } from "../protocol/v1.ts";
import { ActivityLog } from "./activity-log.ts";
import { EncryptedIndexedJournal } from "./indexed-journal.ts";
import {
  createPairingBundle, createRecoveryKit, decryptVaultName, defaultAttachmentFilters,
  defaultConfigSyncOptions, deriveAccountKeys, deriveVaultKey, encryptVaultName,
  generateRecoveryCode, journalEncryptionKey, newVaultKey, normalizeRecoveryCode, openRecoveryKit,
  parsePairingBundle, parseProfile, prepareAccountSetup, serviceOrigin, unlockDevice,
  unwrapMasterKeyFromServer, unwrapOwnerCredential, validatePassphrase, wrapDevice,
  wrapMasterKeyForServer, wrapOwnerCredential,
} from "./key-wrap.ts";
import type { AttachmentFilters, ConfigSyncOptions, DeviceProfile, SyncPace } from "./key-wrap.ts";
import { ObsidianVault, leafPaths } from "./obsidian-vault.ts";
import { createLiveCursorExtension, setRemoteCursorsEffect } from "./live-cursors.ts";
import type { LocalCursorPosition } from "./live-cursors.ts";
import { colorForDevice, derivePresenceKey, openPresence, quickDocHash, quickDocHashDoc, sealPresence } from "./presence.ts";
import type { PresencePayload, RemoteCursor } from "./presence.ts";
import { ForegroundScheduler } from "./scheduler.ts";
import type { EffectivePace, SyncRunHints } from "./scheduler.ts";
import {
  clearUnlockedSession, hasOsKeychain, loadUnlockedSession, saveUnlockedSession,
} from "./session-store.ts";
import { CloudSyncSettings } from "./ui.ts";
import {
  ConflictResolveModal, DeletedFilesModal, IssuesModal, SyncLogModal, UnlockModal,
  VaultHealthModal, VersionsModal,
} from "./ui-modals.ts";
import { WakeClient } from "./wake-client.ts";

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

interface ActiveDevice {
  engine: Reconciler;
  api: VaultApi;
  primaryApi: VaultApi;
  vaultCrypto: VaultCrypto;
  vaultAdapter: ObsidianVault;
  filter: SyncFilter;
  journal: DurableJournal;
  storage: EncryptedIndexedJournal;
  wake: WakeClient;
  presenceKey: CryptoKey;
  lifecycle: AbortController;
  masterKey: Bytes;
  credential: string;
  release: () => void;
  lastCheckpoint: { generation: string; revision: number } | null;
  knownRemote: { generation: string; revision: number } | null;
}

async function reserveDevice(deviceId: string): Promise<() => void> {
  if (!navigator.locks) throw new Error("This Obsidian runtime does not support exclusive journal access");
  let release!: () => void;
  const held = new Promise<void>((resolve) => { release = resolve; });
  return new Promise((resolve, reject) => {
    void navigator.locks.request(`cloudsync-device-${deviceId}`, { ifAvailable: true }, async (lock) => {
      if (!lock) { reject(new Error("This CloudSync device is active in another window")); return; }
      resolve(release);
      await held;
    }).catch(reject);
  });
}

function obsidianTransport(lifecycle?: AbortSignal): VaultTransport {
  return async (request) => {
    lifecycle?.throwIfAborted();
    const signal = lifecycle && typeof AbortSignal.any === "function"
      ? AbortSignal.any([request.signal, lifecycle])
      : request.signal;
    signal.throwIfAborted();

    if (typeof requestUrl !== "function") {
      return fetch(new Request(request, { signal }));
    }

    const headers: Record<string, string> = {};
    let contentType: string | undefined;
    request.headers.forEach((value, key) => {
      if (key.toLowerCase() === "content-type") contentType = value;
      else headers[key] = value;
    });

    let body: string | ArrayBuffer | undefined;
    if (request.method !== "GET" && request.method !== "HEAD" && request.body !== null) {
      body = contentType?.toLowerCase().startsWith("application/json")
        ? await request.text()
        : await request.arrayBuffer();
    }

    let onAbort: (() => void) | undefined;
    const abortPromise = new Promise<never>((_resolve, reject) => {
      if (signal.aborted) {
        reject(signal.reason instanceof Error ? signal.reason : new Error("Request aborted"));
        return;
      }
      onAbort = () => reject(signal.reason instanceof Error ? signal.reason : new Error("Request aborted"));
      signal.addEventListener("abort", onAbort, { once: true });
    });

    try {
      const response = await Promise.race([
        requestUrl({
          url: request.url,
          method: request.method,
          headers,
          ...(contentType !== undefined ? { contentType } : {}),
          ...(body !== undefined ? { body } : {}),
          throw: false,
        }),
        abortPromise,
      ]);
      const nullBody = response.status === 204 || response.status === 205 || response.status === 304 || response.status === 101;
      return new Response(nullBody ? null : response.arrayBuffer, {
        status: response.status,
        headers: response.headers,
      });
    } finally {
      if (onAbort) signal.removeEventListener("abort", onAbort);
    }
  };
}

const defaultObsidianTransport = obsidianTransport();

function authenticatedTransport(lifecycle: AbortSignal): VaultTransport {
  return obsidianTransport(lifecycle);
}

function defaultDeviceName(): string {
  if (Platform.isAndroidApp) return "Android";
  if (Platform.isIosApp) return "iOS";
  if (Platform.isMacOS) return "Mac";
  if (Platform.isWin) return "Windows";
  if (Platform.isLinux) return "Linux";
  return "Obsidian Device";
}

export default class CloudSyncPlugin extends Plugin {
  readonly activityLog = new ActivityLog(500);
  #profile: DeviceProfile | null = null;
  #profileInvalid = false;
  #session: ActiveDevice | null = null;
  #scheduler: ForegroundScheduler | null = null;
  #statusBar: HTMLElement | null = null;
  #status = "Locked";
  #progress: SyncProgress | null = null;
  #busy = false;
  #unloading = false;
  #ready = false;
  #bootstrapConflict = false;
  #notifiedConflicts = new Set<string>();
  #statusListeners = new Set<() => void>();
  #remoteCursors = new Map<string, RemoteCursor>();
  #pendingRemoteCursors = new Map<string, RemoteCursor>();
  #cursorThrottleTimer: ReturnType<typeof setTimeout> | undefined;
  #cursorCleanupTimer: ReturnType<typeof setInterval> | undefined;
  #fastSaveTimer: ReturnType<typeof setTimeout> | undefined;
  #fastSaveMaxTimer: ReturnType<typeof setTimeout> | undefined;
  #pendingCursor: { path: string | null; pos: LocalCursorPosition; docHash?: string } | null = null;
  #lastCursorSentAt = 0;
  #lastActivePath: string | null = null;
  readonly #docHashCache = new WeakMap<object, string>();

  get connected(): boolean { return this.#profile !== null; }
  get unlocked(): boolean { return this.#session !== null; }
  get liveConnected(): boolean { return this.#session?.wake.connected ?? false; }
  get activePeerCount(): number { return this.#session?.wake.peerCount ?? 0; }
  get syncPace(): SyncPace { return this.#profile?.syncPace ?? "auto"; }
  get effectivePace(): EffectivePace {
    if (this.syncPace === "eco") return "eco";
    if (!this.liveConnected) return "polling";
    if (this.syncPace === "live") return "live";
    return this.activePeerCount > 0 ? "live" : "solo";
  }
  get livePushBurstActive(): boolean { return this.effectivePace === "live"; }
  get shouldSendLiveCursors(): boolean {
    return this.liveConnected && this.liveCursorsEnabled && this.syncPace !== "eco" &&
      (this.activePeerCount > 0 || this.syncPace === "live");
  }
  get liveCursorsEnabled(): boolean { return this.#profile?.liveCursors !== false; }
  get autoMergeEnabled(): boolean { return this.#profile?.autoMerge !== false; }
  get invalidProfile(): boolean { return this.#profileInvalid; }
  get status(): string { return this.#status; }
  get progress(): SyncProgress | null { return this.#progress; }
  get pendingBootstrap(): boolean { return this.#profile?.phase === "bootstrap-pending"; }
  get bootstrapConflict(): boolean { return this.#bootstrapConflict; }
  get scopeMismatch(): boolean { return this.#profile !== null && this.#profile.localScope !== this.#localScope(); }
  get stayUnlockedEnabled(): boolean { return Boolean(this.#profile?.stayUnlocked); }
  get hasOwnerCredential(): boolean { return Boolean(this.#profile?.ownerSecret); }
  get osKeychainAvailable(): boolean { return hasOsKeychain(); }
  get defaultDeviceName(): string { return defaultDeviceName(); }

  get profileInfo(): {
    origin: string;
    vaultId: string;
    primaryVaultId: string;
    vaultName: string;
    deviceId: string;
    deviceName: string;
    excludedFolders: string[];
    filters: AttachmentFilters;
    configSync: ConfigSyncOptions;
  } | null {
    if (this.#profile === null) return null;
    return {
      origin: this.#profile.origin,
      vaultId: this.#profile.vaultId,
      primaryVaultId: this.#profile.primaryVaultId ?? this.#profile.vaultId,
      vaultName: this.#profile.vaultName ?? this.app.vault.getName(),
      deviceId: this.#profile.deviceId,
      deviceName: this.#profile.deviceName ?? defaultDeviceName(),
      excludedFolders: [...(this.#profile.excludedFolders ?? [])],
      filters: { ...defaultAttachmentFilters, ...(this.#profile.filters ?? {}) },
      configSync: { ...defaultConfigSyncOptions, ...(this.#profile.configSync ?? {}) },
    };
  }

  onStatusChange(listener: () => void): () => void {
    this.#statusListeners.add(listener);
    return () => { this.#statusListeners.delete(listener); };
  }

  #notifyStatusListeners(): void {
    for (const listener of this.#statusListeners) {
      try { listener(); } catch { /* ignore */ }
    }
  }

  async onload(): Promise<void> {
    try { this.#profile = parseProfile(await this.loadData()); }
    catch { this.#profileInvalid = true; }
    if (Platform.isDesktop) {
      this.#statusBar = this.addStatusBarItem();
      this.#statusBar.addClass("mod-clickable");
      this.registerDomEvent(this.#statusBar, "click", () => this.#openPrimaryModal());
    }
    this.#updateStatus(this.#profileInvalid ? "Device profile is unreadable" : this.scopeMismatch ? "Vault moved. Update location in settings." : this.connected ? "Locked" : "Set up a device");
    this.addSettingTab(new CloudSyncSettings(this.app, this));
    this.addCommand({ id: "unlock-cloudsync", name: "Unlock CloudSync", callback: () => this.#openPrimaryModal() });
    this.addCommand({ id: "sync-now", name: "Sync now", callback: () => this.#manualSync() });
    this.addCommand({ id: "show-status", name: "Show sync status", callback: () => new IssuesModal(this.app, this).open() });
    this.addCommand({ id: "retained-versions", name: "View version history", callback: () => this.#showVersions() });
    this.addCommand({ id: "deleted-files", name: "View deleted files", callback: () => this.#showDeletedFiles() });
    this.addCommand({ id: "resolve-conflicts", name: "Resolve sync conflicts", callback: () => {
      if (!this.#session) { new Notice("Unlock CloudSync in settings"); return; }
      new ConflictResolveModal(this.app, this).open();
    } });
    this.addCommand({ id: "vault-health", name: "Vault health check", callback: () => {
      if (!this.#session) { new Notice("Unlock CloudSync in settings"); return; }
      new VaultHealthModal(this.app, this).open();
    } });
    this.addCommand({ id: "activity-log", name: "View sync activity log", callback: () => new SyncLogModal(this.app, this).open() });
    this.addRibbonIcon("refresh-cw", "CloudSync status", () => this.#openPrimaryModal());
    this.registerEditorExtension(createLiveCursorExtension((view, pos, docChanged) => this.#onEditorUpdate(view, pos, docChanged)));
    this.registerEvent(this.app.workspace.on("active-leaf-change", () => this.#onActiveLeafChange()));

    this.registerEvent(this.app.workspace.on("file-menu", (menu, file) => {
      if (!(file instanceof TFile) || !this.#session) return;
      menu.addItem((item) => {
        item.setTitle("CloudSync: Version history")
          .setIcon("history")
          .onClick(() => new VersionsModal(this.app, this, file.path).open());
      });
    }));

    this.app.workspace.onLayoutReady(() => {
      if (this.#unloading) return;
      this.#ready = true;
      void this.#maybeAutoUnlock();
    });

    this.registerDomEvent(document, "visibilitychange", () => this.#connectivity());
    this.registerDomEvent(window, "focus", () => this.#connectivity());
    this.registerDomEvent(window, "blur", () => this.#scheduler?.flushLocal());
    this.registerDomEvent(window, "online", () => this.#connectivity());
    this.registerDomEvent(window, "offline", () => this.#connectivity());
    this.registerEvent(this.app.vault.on("create", (file) => {
      const session = this.#session;
      if (!session || session.vaultAdapter.isMutating(file.path)) return;
      for (const path of leafPaths(file)) session.engine.markDirty(path);
      this.#scheduler?.activity();
    }));
    this.registerEvent(this.app.vault.on("modify", (file) => {
      const session = this.#session;
      if (!session || session.vaultAdapter.isMutating(file.path)) return;
      for (const path of leafPaths(file)) session.engine.markDirty(path);
      this.#scheduler?.activity();
    }));
    this.registerEvent(this.app.vault.on("delete", (file) => {
      const session = this.#session;
      if (!session) return;
      const paths = leafPaths(file).filter((path) => !session.vaultAdapter.isMutating(path));
      if (paths.length === 0) return;
      const intents = paths.map((path) => session.engine.observe({ kind: "delete", path }));
      this.#recordEvents(intents);
    }));
    this.registerEvent(this.app.vault.on("rename", (file, oldPath) => {
      const session = this.#session;
      if (!session) return;
      const paths = leafPaths(file).filter((destination) => !session.vaultAdapter.isMutating(destination));
      if (paths.length === 0) return;
      const intents = paths.map((destination) => session.engine.observe({ kind: "rename",
        path: oldPath + destination.slice(file.path.length), destination }));
      this.#recordEvents(intents);
    }));
  }

  async #maybeAutoUnlock(): Promise<void> {
    const profile = this.#profile;
    if (!profile || this.#session || this.scopeMismatch || this.#profileInvalid || this.#unloading) {
      this.#scheduler?.refresh();
      return;
    }
    if (profile.stayUnlocked) {
      try {
        const stored = await loadUnlockedSession(profile.deviceId);
        if (stored && !this.#unloading && !this.#session) {
          try {
            await this.#activate(profile, stored.key, stored.credential, false);
            this.activityLog.record({ kind: "info", detail: "Auto-unlocked via saved device session" });
            return;
          } finally {
            stored.key.fill(0);
          }
        }
      } catch {
        // Fall through to locked state
      }
    }
    if (this.connected && !this.unlocked && !this.#unloading) {
      new Notice("CloudSync is locked. Click the CloudSync icon to unlock.", 6000);
    }
  }

  #openPrimaryModal(): void {
    if (this.connected && !this.unlocked && !this.scopeMismatch && !this.invalidProfile) {
      new UnlockModal(this.app, this).open();
      return;
    }
    new IssuesModal(this.app, this).open();
  }

  onunload(): void {
    this.#unloading = true;
    void this.lock(false).catch(() => {});
  }

  #recordEvents(intents: Promise<void>[]): void {
    void Promise.all(intents).then(() => {
      this.#scheduler?.activity();
      this.#scheduler?.flushLocal();
    }, () => this.#updateStatus("Could not record a local change"));
  }

  #available(): boolean {
    return this.#ready && !this.#unloading && this.#session !== null && !this.pendingBootstrap && document.visibilityState !== "hidden" && navigator.onLine;
  }

  #connectivity(): void {
    if (this.#available()) {
      this.#session?.wake.start();
      this.#scheduler?.refresh();
    } else {
      this.#session?.wake.stop();
      this.#scheduler?.suspend();
      if (this.#session && this.#ready && !this.pendingBootstrap && !navigator.onLine) this.#updateStatus("Offline");
    }
  }

  #updateStatus(status: string): void {
    this.#status = status;
    this.#renderStatusBar();
    this.#notifyStatusListeners();
  }

  #renderStatusBar(): void {
    if (!this.#statusBar) return;
    if (this.#progress) {
      const label = this.#progress.phase === "pulling"
        ? `Pulling ${this.#progress.done}/${this.#progress.total}`
        : `Uploading ${this.#progress.done}`;
      this.#statusBar.setText(`CloudSync · ${label}`);
      return;
    }
    const modeSuffix = !this.liveConnected
      ? ""
      : this.effectivePace === "live"
        ? (this.activePeerCount > 0 ? ` · Live (${this.activePeerCount} ${this.activePeerCount === 1 ? "peer" : "peers"})` : " · Live")
        : this.effectivePace === "eco"
          ? " · Eco"
          : " · Quiet";
    const suffix = this.#status === "Up to date" ? `Up to date${modeSuffix}` : this.#status;
    this.#statusBar.setText(`CloudSync · ${suffix}`);
  }

  #localScope(): string {
    const vault = this.app.vault;
    const identity = vault.adapter instanceof FileSystemAdapter ? vault.adapter.getBasePath() : vault.adapter.getName();
    return JSON.stringify([vault.getName(), vault.configDir, identity]);
  }

  parsePairingCode(raw: string) {
    return parsePairingBundle(raw);
  }

  async enroll(input: {
    origin: string;
    invitation: string;
    passphrase: string;
    kit: string | null;
    deviceName?: string;
    stayUnlocked?: boolean;
    ownerCredential?: string;
  }): Promise<string | null> {
    if (this.#profile !== null || this.#profileInvalid || this.#busy) {
      throw new Error("This vault already has a CloudSync profile or setup is in progress");
    }
    this.#busy = true;
    let key: Bytes | undefined;
    try {
      const origin = serviceOrigin(input.origin);
      validatePassphrase(input.passphrase);
      const deviceName = (input.deviceName ?? "").trim() || defaultDeviceName();
      const recovery = input.kit === null ? null : await openRecoveryKit(input.kit, input.passphrase);
      key = recovery?.key ?? newVaultKey();
      const registration = await redeemDevice(origin, input.invitation.trim(), defaultObsidianTransport, deviceName);
      if (recovery && recovery.vaultId !== registration.vaultId) throw new Error("The recovery kit belongs to a different vault");
      const api = new VaultApi(origin, registration.deviceCredential, defaultObsidianTransport);
      if (recovery === null) {
        const initial = await api.snapshot(null, 1);
        if (initial.generation !== registration.generation || initial.revision !== 0 || initial.files.length !== 0 || initial.nextCursor !== null) {
          throw new Error("This service already has vault history. Connect with its recovery kit.");
        }
      } else {
        const verifier = await VaultCrypto.importKey(registration.vaultId, key, new PortablePaths([this.app.vault.configDir], {
          allowSafeConfigSync: true,
          configDir: this.app.vault.configDir,
        }));
        await api.confirmKey(await verifier.bootstrapProof(), false);
      }
      const ownerSecret = input.ownerCredential?.trim()
        ? await wrapOwnerCredential(origin, input.passphrase, input.ownerCredential.trim())
        : undefined;
      const kit = recovery === null ? await createRecoveryKit(registration.vaultId, key, input.passphrase) : null;
      const localName = this.app.vault.getName();
      const profile = await wrapDevice({
        origin,
        vaultId: registration.vaultId,
        primaryVaultId: registration.vaultId,
        vaultName: localName,
        deviceId: registration.deviceId,
        deviceName,
        localScope: this.#localScope(),
        stayUnlocked: Boolean(input.stayUnlocked),
        ...(ownerSecret ? { ownerSecret } : {}),
      }, input.passphrase, key, registration.deviceCredential, kit);
      await this.#activate(profile, key, registration.deviceCredential, true);
      if (input.stayUnlocked) {
        await saveUnlockedSession(profile.deviceId, key, registration.deviceCredential).catch(() => {});
      }
      return kit;
    } finally {
      key?.fill(0);
      this.#busy = false;
    }
  }

  async #buildPendingBind(input: {
    origin: string;
    passphrase: string;
    deviceName: string;
    stayUnlocked?: boolean;
    preferredVaultId?: string;
    ownerCredential?: string;
    primaryId: string;
    deviceId: string;
    deviceCredential: string;
    masterKey: Bytes;
  }): Promise<PendingVaultBind> {
    const { origin, passphrase, deviceName, primaryId, deviceId, deviceCredential, masterKey } = input;
    const primaryApi = new VaultApi(origin, deviceCredential, defaultObsidianTransport);
    let remoteVaults: DecryptedVaultChoice[] = [];
    try {
      const { vaults } = await primaryApi.listVaults();
      for (const item of vaults) {
        const decrypted = item.encryptedName ? await decryptVaultName(masterKey, item.vaultId, item.encryptedName) : null;
        remoteVaults.push({
          vaultId: item.vaultId,
          name: decrypted,
          revision: item.revision,
          blobBytes: item.blobBytes,
          isPrimary: item.vaultId === primaryId,
        });
      }
    } catch {
      remoteVaults = [{
        vaultId: primaryId,
        name: null,
        revision: 0,
        blobBytes: 0,
        isPrimary: true,
      }];
    }

    const localVaultName = this.app.vault.getName();
    const foldedLocal = localVaultName.trim().toLowerCase();
    const matchedVault = remoteVaults.find((v) => v.name !== null && v.name.trim().toLowerCase() === foldedLocal) ?? null;
    const preferredVault = input.preferredVaultId
      ? remoteVaults.find((v) => v.vaultId === input.preferredVaultId) ?? null
      : null;

    let settled = false;
    const cleanup = () => {
      if (!settled) {
        settled = true;
        masterKey.fill(0);
        this.#busy = false;
      }
    };

    const confirm = async (choice: { kind: "existing"; vaultId: string; name: string } | { kind: "create"; name: string }) => {
      if (settled) throw new Error("This vault binding session has already finished");
      try {
        let targetVaultId: string;
        let vaultName: string;
        const paths = new PortablePaths([this.app.vault.configDir], {
          allowSafeConfigSync: true,
          configDir: this.app.vault.configDir,
        });

        if (choice.kind === "create") {
          targetVaultId = crypto.randomUUID();
          vaultName = choice.name.trim() || localVaultName;
          const encName = await encryptVaultName(masterKey, targetVaultId, vaultName);
          await primaryApi.createVault(encName, targetVaultId);
          const targetKey = await deriveVaultKey(masterKey, primaryId, targetVaultId);
          try {
            const verifier = await VaultCrypto.importKey(targetVaultId, targetKey, paths);
            const targetApi = new VaultApi(origin, deviceCredential, defaultObsidianTransport, targetVaultId);
            await targetApi.confirmKey(await verifier.bootstrapProof(), true);
          } finally {
            targetKey.fill(0);
          }
        } else {
          targetVaultId = choice.vaultId;
          vaultName = choice.name.trim() || localVaultName;
          const targetKey = await deriveVaultKey(masterKey, primaryId, targetVaultId);
          try {
            const verifier = await VaultCrypto.importKey(targetVaultId, targetKey, paths);
            const targetApi = new VaultApi(
              origin,
              deviceCredential,
              defaultObsidianTransport,
              targetVaultId === primaryId ? undefined : targetVaultId,
            );
            await targetApi.confirmKey(await verifier.bootstrapProof(), false);
            const existingSummary = remoteVaults.find((v) => v.vaultId === targetVaultId);
            if (existingSummary && existingSummary.name === null) {
              const encName = await encryptVaultName(masterKey, targetVaultId, vaultName);
              await primaryApi.updateVaultName(targetVaultId, encName).catch(() => {});
            }
          } finally {
            targetKey.fill(0);
          }
        }

        const ownerSecret = input.ownerCredential?.trim()
          ? await wrapOwnerCredential(origin, passphrase, input.ownerCredential.trim())
          : undefined;
        const profile = await wrapDevice({
          origin,
          vaultId: targetVaultId,
          primaryVaultId: primaryId,
          vaultName,
          deviceId,
          deviceName,
          localScope: this.#localScope(),
          stayUnlocked: Boolean(input.stayUnlocked),
          ...(ownerSecret ? { ownerSecret } : {}),
        }, passphrase, masterKey, deviceCredential, null);
        await this.#activate(profile, masterKey, deviceCredential, true);
        if (input.stayUnlocked) {
          await saveUnlockedSession(profile.deviceId, masterKey, deviceCredential).catch(() => {});
        }
        cleanup();
      } catch (error) {
        cleanup();
        throw error;
      }
    };

    return {
      origin,
      localVaultName,
      deviceName,
      primaryVaultId: primaryId,
      matchedVault,
      preferredVault,
      vaults: remoteVaults,
      confirm,
      cancel: cleanup,
    };
  }

  async inspectExistingForBind(input: {
    origin: string;
    invitation: string;
    passphrase: string;
    kit: string;
    deviceName?: string;
    stayUnlocked?: boolean;
    preferredVaultId?: string;
    ownerCredential?: string;
  }): Promise<PendingVaultBind> {
    if (this.#profile !== null || this.#profileInvalid || this.#busy) {
      throw new Error("This vault already has a CloudSync profile or setup is in progress");
    }
    this.#busy = true;
    try {
      const origin = serviceOrigin(input.origin);
      validatePassphrase(input.passphrase);
      const deviceName = (input.deviceName ?? "").trim() || defaultDeviceName();
      const recovery = await openRecoveryKit(input.kit, input.passphrase);
      const masterKey = recovery.key.slice();
      const registration = await redeemDevice(origin, input.invitation.trim(), defaultObsidianTransport, deviceName);
      if (recovery.vaultId !== registration.vaultId) {
        masterKey.fill(0);
        throw new Error("The recovery kit belongs to a different service");
      }
      return await this.#buildPendingBind({
        origin,
        passphrase: input.passphrase,
        deviceName,
        ...(input.stayUnlocked !== undefined ? { stayUnlocked: input.stayUnlocked } : {}),
        ...(input.preferredVaultId ? { preferredVaultId: input.preferredVaultId } : {}),
        ...(input.ownerCredential ? { ownerCredential: input.ownerCredential } : {}),
        primaryId: registration.vaultId,
        deviceId: registration.deviceId,
        deviceCredential: registration.deviceCredential,
        masterKey,
      });
    } catch (error) {
      this.#busy = false;
      throw error;
    }
  }

  async getAccountParams(rawOrigin?: string): Promise<AuthParamsResponse> {
    const origin = serviceOrigin(rawOrigin ?? this.#profile?.origin ?? "");
    return fetchAuthParams(origin, defaultObsidianTransport);
  }

  async inspectLoginForBind(input: {
    origin: string;
    password: string;
    totpCode?: string;
    deviceName?: string;
    stayUnlocked?: boolean;
  }): Promise<PendingVaultBind> {
    if (this.#profile !== null || this.#profileInvalid || this.#busy) {
      throw new Error("This vault already has a CloudSync profile or setup is in progress");
    }
    this.#busy = true;
    try {
      const origin = serviceOrigin(input.origin);
      const deviceName = (input.deviceName ?? "").trim() || defaultDeviceName();
      const params = await fetchAuthParams(origin, defaultObsidianTransport);
      if (!params.configured || !params.authSalt) {
        throw new Error("Password login is not enabled on this server yet. Enable it from an already-connected device or set up with an invitation.");
      }
      if (params.totpRequired && !input.totpCode?.trim()) {
        throw new Error("Enter your 6-digit 2FA code");
      }
      const { authSecret, wrapKey } = await deriveAccountKeys(input.password, params.authSalt);
      const login = await loginWithPassword(origin, {
        authSecret,
        ...(input.totpCode?.trim() ? { totpCode: input.totpCode.trim() } : {}),
        deviceName,
      }, defaultObsidianTransport);
      const masterKey = await unwrapMasterKeyFromServer(login.wrappedMasterKey, login.vaultId, wrapKey, "account");
      return await this.#buildPendingBind({
        origin,
        passphrase: input.password,
        deviceName,
        ...(input.stayUnlocked !== undefined ? { stayUnlocked: input.stayUnlocked } : {}),
        primaryId: login.vaultId,
        deviceId: login.deviceId,
        deviceCredential: login.deviceCredential,
        masterKey,
      });
    } catch (error) {
      this.#busy = false;
      throw error;
    }
  }

  async recoverAccountAndBind(input: {
    origin: string;
    recoveryCode: string;
    newPassword: string;
    totpCode?: string;
    deviceName?: string;
    stayUnlocked?: boolean;
  }): Promise<PendingVaultBind> {
    if (this.#profile !== null || this.#profileInvalid || this.#busy) {
      throw new Error("This vault already has a CloudSync profile or setup is in progress");
    }
    this.#busy = true;
    try {
      const origin = serviceOrigin(input.origin);
      validatePassphrase(input.newPassword);
      const deviceName = (input.deviceName ?? "").trim() || defaultDeviceName();
      const normalizedCode = normalizeRecoveryCode(input.recoveryCode);
      const params = await fetchAuthParams(origin, defaultObsidianTransport);
      if (!params.configured || !params.recoverySalt) {
        throw new Error("Account recovery is not configured on this server");
      }
      if (params.totpRequired && !input.totpCode?.trim()) {
        throw new Error("Enter your 6-digit 2FA code");
      }
      const recoveryKeys = await deriveAccountKeys(normalizedCode, params.recoverySalt);
      const bundle = await fetchRecoveryKey(origin, {
        recoveryAuthSecret: recoveryKeys.authSecret,
        ...(input.totpCode?.trim() ? { totpCode: input.totpCode.trim() } : {}),
      }, defaultObsidianTransport);
      const masterKey = await unwrapMasterKeyFromServer(bundle.recoveryWrappedKey, bundle.vaultId, recoveryKeys.wrapKey, "recovery");
      const newPassKeys = await deriveAccountKeys(input.newPassword);
      const newWrappedMasterKey = await wrapMasterKeyForServer(masterKey, bundle.vaultId, newPassKeys.wrapKey, "account");
      const redeemed = await recoverAccountPassword(origin, {
        recoveryAuthSecret: recoveryKeys.authSecret,
        ...(input.totpCode?.trim() ? { totpCode: input.totpCode.trim() } : {}),
        authSalt: newPassKeys.salt,
        authSecret: newPassKeys.authSecret,
        wrappedMasterKey: newWrappedMasterKey,
        deviceName,
      }, defaultObsidianTransport);
      return await this.#buildPendingBind({
        origin,
        passphrase: input.newPassword,
        deviceName,
        ...(input.stayUnlocked !== undefined ? { stayUnlocked: input.stayUnlocked } : {}),
        primaryId: redeemed.vaultId,
        deviceId: redeemed.deviceId,
        deviceCredential: redeemed.deviceCredential,
        masterKey,
      });
    } catch (error) {
      this.#busy = false;
      throw error;
    }
  }

  async setupAccountLogin(password: string): Promise<{ recoveryCode: string }> {
    const session = this.#session;
    const profile = this.#profile;
    if (!session || !profile) throw new Error("Unlock CloudSync first");
    const primaryVaultId = profile.primaryVaultId ?? profile.vaultId;
    const { recoveryCode, setup } = await prepareAccountSetup(session.masterKey, primaryVaultId, password);
    await session.primaryApi.setupAccount(setup);
    this.activityLog.record({ kind: "info", detail: "Account password login enabled" });
    this.#notifyStatusListeners();
    return { recoveryCode };
  }

  async changeAccountPassword(newPassword: string, totpCode?: string, regenerateRecoveryCode = false): Promise<{ recoveryCode?: string }> {
    const session = this.#session;
    const profile = this.#profile;
    if (!session || !profile) throw new Error("Unlock CloudSync first");
    validatePassphrase(newPassword);
    const primaryVaultId = profile.primaryVaultId ?? profile.vaultId;
    const passKeys = await deriveAccountKeys(newPassword);
    const wrappedMasterKey = await wrapMasterKeyForServer(session.masterKey, primaryVaultId, passKeys.wrapKey, "account");
    let recoveryCode: string | undefined;
    let recoveryPatch: { recoverySalt: string; recoveryAuthSecret: string; recoveryWrappedKey: string } | undefined;
    if (regenerateRecoveryCode) {
      recoveryCode = generateRecoveryCode();
      const recKeys = await deriveAccountKeys(normalizeRecoveryCode(recoveryCode));
      recoveryPatch = {
        recoverySalt: recKeys.salt,
        recoveryAuthSecret: recKeys.authSecret,
        recoveryWrappedKey: await wrapMasterKeyForServer(session.masterKey, primaryVaultId, recKeys.wrapKey, "recovery"),
      };
    }
    await session.primaryApi.updateAccountPassword({
      authSalt: passKeys.salt,
      authSecret: passKeys.authSecret,
      wrappedMasterKey,
      ...(totpCode?.trim() ? { totpCode: totpCode.trim() } : {}),
      ...(recoveryPatch ?? {}),
    });
    // Also re-wrap the local device profile with the new password so local unlock matches
    const updatedProfile = await wrapDevice({
      origin: profile.origin,
      vaultId: profile.vaultId,
      ...(profile.primaryVaultId ? { primaryVaultId: profile.primaryVaultId } : {}),
      ...(profile.vaultName ? { vaultName: profile.vaultName } : {}),
      deviceId: profile.deviceId,
      ...(profile.deviceName ? { deviceName: profile.deviceName } : {}),
      localScope: profile.localScope,
      ...(profile.stayUnlocked !== undefined ? { stayUnlocked: profile.stayUnlocked } : {}),
      ...(profile.ownerSecret !== undefined ? { ownerSecret: profile.ownerSecret } : {}),
      ...(profile.excludedFolders ? { excludedFolders: profile.excludedFolders } : {}),
      ...(profile.filters ? { filters: profile.filters } : {}),
      ...(profile.configSync ? { configSync: profile.configSync } : {}),
    }, newPassword, session.masterKey, session.credential, profile.recoveryKit);
    await this.saveData(updatedProfile);
    this.#profile = updatedProfile;
    this.activityLog.record({ kind: "info", detail: "Account password updated" });
    return recoveryCode ? { recoveryCode } : {};
  }

  async beginTotpSetup(): Promise<AuthTotpBeginResponse> {
    const session = this.#session;
    if (!session) throw new Error("Unlock CloudSync first");
    return session.primaryApi.beginTotp();
  }

  async confirmTotpSetup(code: string): Promise<void> {
    const session = this.#session;
    if (!session) throw new Error("Unlock CloudSync first");
    await session.primaryApi.confirmTotp(code.trim());
    this.activityLog.record({ kind: "info", detail: "2FA (TOTP) enabled" });
    this.#notifyStatusListeners();
  }

  async disableTotp(password: string, totpCode: string): Promise<void> {
    const session = this.#session;
    const profile = this.#profile;
    if (!session || !profile) throw new Error("Unlock CloudSync first");
    const params = await fetchAuthParams(profile.origin, defaultObsidianTransport);
    if (!params.configured || !params.authSalt) throw new Error("Account login is not configured");
    const { authSecret } = await deriveAccountKeys(password, params.authSalt);
    await session.primaryApi.disableTotp({ authSecret, totpCode: totpCode.trim() });
    this.activityLog.record({ kind: "info", detail: "2FA (TOTP) disabled" });
    this.#notifyStatusListeners();
  }

  async listDevicesWithPassword(password: string, totpCode?: string): Promise<Device[]> {
    const profile = this.#profile;
    if (!profile) throw new Error("Set up a device first");
    const params = await fetchAuthParams(profile.origin, defaultObsidianTransport);
    if (!params.configured || !params.authSalt) throw new Error("Account login is not configured on this server");
    const { authSecret } = await deriveAccountKeys(password, params.authSalt);
    const { devices } = await listAccountDevices(profile.origin, {
      authSecret,
      ...(totpCode?.trim() ? { totpCode: totpCode.trim() } : {}),
    }, defaultObsidianTransport);
    return devices;
  }

  async revokeDeviceWithPassword(deviceId: string, password: string, totpCode?: string): Promise<void> {
    const profile = this.#profile;
    if (!profile) throw new Error("Set up a device first");
    const params = await fetchAuthParams(profile.origin, defaultObsidianTransport);
    if (!params.configured || !params.authSalt) throw new Error("Account login is not configured on this server");
    const { authSecret } = await deriveAccountKeys(password, params.authSalt);
    await revokeAccountDevice(profile.origin, deviceId, {
      authSecret,
      ...(totpCode?.trim() ? { totpCode: totpCode.trim() } : {}),
    }, defaultObsidianTransport);
  }

  async unlock(passphrase: string, rememberSession?: boolean): Promise<void> {
    const profile = this.#profile;
    if (!profile || this.#busy || this.#session) throw new Error("CloudSync has no locked device available");
    this.#busy = true;
    let secrets;
    try {
      secrets = await unlockDevice(profile, passphrase);
      let updatedProfile = profile;
      if (rememberSession !== undefined && rememberSession !== Boolean(profile.stayUnlocked)) {
        updatedProfile = { ...profile, stayUnlocked: rememberSession };
        await this.saveData(updatedProfile);
        this.#profile = updatedProfile;
      }
      await this.#activate(updatedProfile, secrets.key, secrets.credential, false);
      if (updatedProfile.stayUnlocked) {
        await saveUnlockedSession(updatedProfile.deviceId, secrets.key, secrets.credential).catch(() => {});
      }
    } finally {
      secrets?.key.fill(0);
      this.#busy = false;
    }
  }

  async setStayUnlocked(enabled: boolean): Promise<"keychain" | "local-db" | "off"> {
    const profile = this.#profile;
    const session = this.#session;
    if (!profile || !session) throw new Error("Unlock CloudSync first");
    const updated: DeviceProfile = { ...profile, stayUnlocked: enabled };
    await this.saveData(updated);
    this.#profile = updated;
    if (enabled) {
      const mode = await saveUnlockedSession(profile.deviceId, session.masterKey, session.credential);
      this.activityLog.record({ kind: "info", detail: `Stay unlocked enabled (${mode})` });
      return mode;
    }
    await clearUnlockedSession(profile.deviceId);
    this.activityLog.record({ kind: "info", detail: "Stay unlocked disabled" });
    return "off";
  }

  async updateSyncSettings(patch: {
    excludedFolders?: string[];
    filters?: AttachmentFilters;
    configSync?: ConfigSyncOptions;
    deviceName?: string;
    vaultName?: string;
    liveCursors?: boolean;
    autoMerge?: boolean;
    syncPace?: SyncPace;
  }): Promise<void> {
    const profile = this.#profile;
    const session = this.#session;
    if (!profile || !session) throw new Error("Unlock CloudSync first");
    const next: DeviceProfile = {
      ...profile,
      ...(patch.excludedFolders !== undefined ? { excludedFolders: normalizeExcludedFolders(patch.excludedFolders) } : {}),
      ...(patch.filters !== undefined ? { filters: { ...patch.filters } } : {}),
      ...(patch.configSync !== undefined ? { configSync: { ...patch.configSync } } : {}),
      ...(patch.deviceName !== undefined ? { deviceName: patch.deviceName.trim() || defaultDeviceName() } : {}),
      ...(patch.vaultName !== undefined ? { vaultName: patch.vaultName.trim() || this.app.vault.getName() } : {}),
      ...(patch.liveCursors !== undefined ? { liveCursors: patch.liveCursors } : {}),
      ...(patch.autoMerge !== undefined ? { autoMerge: patch.autoMerge } : {}),
      ...(patch.syncPace !== undefined ? { syncPace: patch.syncPace } : {}),
    };
    await this.saveData(next);
    this.#profile = next;
    if (patch.liveCursors === false || patch.syncPace === "eco") {
      this.#clearFastSaveTimers();
      this.#remoteCursors.clear();
      this.#pendingRemoteCursors.clear();
      this.#dispatchRemoteCursors();
      if (this.activePeerCount > 0) {
        void this.#sendPresenceNow({ path: null, line: 0, ch: 0, deviceName: next.deviceName ?? defaultDeviceName(), ts: Date.now() });
      }
    } else if (patch.liveCursors === true || patch.syncPace !== undefined) {
      if (!this.livePushBurstActive) this.#clearFastSaveTimers();
      this.#dispatchRemoteCursors();
      if (this.shouldSendLiveCursors) this.#broadcastCurrentCursor();
    }
    session.filter.update({
      excludedFolders: next.excludedFolders ?? [],
      filters: { ...defaultAttachmentFilters, ...(next.filters ?? {}) },
      configSync: { ...defaultConfigSyncOptions, ...(next.configSync ?? {}) },
    });
    if (patch.vaultName !== undefined) {
      const enc = await encryptVaultName(session.masterKey, next.vaultId, next.vaultName ?? this.app.vault.getName());
      await session.primaryApi.updateVaultName(next.vaultId, enc).catch(() => {});
    }
    const filterChanged = patch.excludedFolders !== undefined || patch.filters !== undefined || patch.configSync !== undefined;
    if (filterChanged) {
      await session.engine.applyFilterChange();
      this.#scheduler?.refresh();
    } else if (patch.syncPace !== undefined) {
      if (this.livePushBurstActive) this.#scheduler?.flushLocal();
      this.#scheduler?.rescheduleIdle();
    }
    this.#renderStatusBar();
    this.#notifyStatusListeners();
  }

  async #activate(profile: DeviceProfile, masterKey: Bytes, credential: string, first: boolean): Promise<void> {
    if (this.#unloading || profile.localScope !== this.#localScope()) {
      throw new Error("This CloudSync profile belongs to a different local vault location");
    }
    const release = await reserveDevice(profile.deviceId);
    let storage: EncryptedIndexedJournal | undefined;
    const primaryVaultId = profile.primaryVaultId ?? profile.vaultId;
    const vaultKey = await deriveVaultKey(masterKey, primaryVaultId, profile.vaultId);
    try {
      const vault = this.app.vault;
      const paths = new PortablePaths([vault.configDir], {
        allowSafeConfigSync: true,
        configDir: vault.configDir,
      });
      const filter = new SyncFilter({
        configDir: vault.configDir,
        excludedFolders: profile.excludedFolders ?? [],
        filters: { ...defaultAttachmentFilters, ...(profile.filters ?? {}) },
        configSync: { ...defaultConfigSyncOptions, ...(profile.configSync ?? {}) },
      });
      const vaultCrypto = await VaultCrypto.importKey(profile.vaultId, vaultKey, paths);
      const presenceKey = await derivePresenceKey(vaultKey, profile.vaultId);
      // Journal key uses the stored key (masterKey) so legacy profiles keep their exact IndexedDB key
      const journalKey = await journalEncryptionKey(profile, masterKey);
      storage = await EncryptedIndexedJournal.open(profile.deviceId, journalKey);
      const previous = await storage.read();
      if (!first && previous === null) throw new Error("The local sync journal is missing. The vault is paused for recovery.");
      if (first && previous !== null) throw new Error("A journal already exists for this device");
      const journal = new DurableJournal(storage);
      let initialCheckpoint: { generation: string; revision: number } | null = null;
      if (first) {
        await journal.save(await journal.read());
        await this.saveData(profile);
        this.#profile = profile;
      } else {
        initialCheckpoint = (await journal.read()).checkpoint;
      }
      if (this.#unloading) throw new Error("CloudSync was disabled during setup");
      const lifecycle = new AbortController();
      const transport = authenticatedTransport(lifecycle.signal);
      const routeVaultId = profile.vaultId === primaryVaultId ? undefined : profile.vaultId;
      const api = new VaultApi(profile.origin, credential, transport, routeVaultId);
      const primaryApi = routeVaultId === undefined ? api : new VaultApi(profile.origin, credential, transport);
      const vaultAdapter = new ObsidianVault(vault, () => filter.configSync);
      const engine = new Reconciler({
        api,
        crypto: vaultCrypto,
        journal,
        vault: vaultAdapter,
        paths,
        filter,
        autoMergeText: () => this.autoMergeEnabled,
        cacheLimitsMs: 30 * 60_000,
        interrupt: () => lifecycle.signal.throwIfAborted(),
        onEvent: (event) => {
          this.activityLog.record(event);
          if (event.kind === "info" && event.detail === "auto-merged" && event.path) {
            new Notice(`CloudSync auto-merged ${event.path}`, 4000);
          }
          if (event.kind === "conflict" && event.path && !this.#notifiedConflicts.has(event.path)) {
            this.#notifiedConflicts.add(event.path);
            new Notice(`CloudSync conflict saved: ${event.path}`, 7000);
          }
        },
        onProgress: (progress) => {
          this.#progress = progress;
          this.#renderStatusBar();
          this.#notifyStatusListeners();
        },
      });
      const wake = new WakeClient({
        origin: profile.origin,
        credential,
        ...(routeVaultId === undefined ? {} : { vaultId: routeVaultId }),
        onWake: ({ revision, generation }) => {
          const activeSession = this.#session;
          if (activeSession) activeSession.knownRemote = { revision, generation };
          const current = activeSession?.lastCheckpoint;
          if (!current || current.generation !== generation || revision > current.revision) {
            this.activityLog.record({ kind: "wake", detail: `rev ${revision}` });
            this.#scheduler?.refresh();
          }
        },
        onStateChange: (connected) => {
          this.activityLog.record({ kind: "info", detail: connected ? "Live push connected" : "Live push disconnected" });
          if (!connected) {
            if (this.#session) this.#session.knownRemote = null;
            this.#clearFastSaveTimers();
            this.#remoteCursors.clear();
            this.#pendingRemoteCursors.clear();
            this.#dispatchRemoteCursors();
          }
          this.#scheduler?.rescheduleIdle();
          this.#renderStatusBar();
          this.#notifyStatusListeners();
        },
        onPeersChange: (count) => {
          if (count > 0) {
            if (this.syncPace === "auto") {
              this.activityLog.record({ kind: "info", detail: `${count} active ${count === 1 ? "peer" : "peers"} online, live sync active` });
              this.#scheduler?.flushLocal();
            }
            if (this.shouldSendLiveCursors) this.#broadcastCurrentCursor();
          } else {
            if (this.syncPace === "auto") {
              this.activityLog.record({ kind: "info", detail: "No other active devices, quiet sync active" });
            }
            if (!this.livePushBurstActive) this.#clearFastSaveTimers();
            if (this.#remoteCursors.size > 0 || this.#pendingRemoteCursors.size > 0) {
              this.#remoteCursors.clear();
              this.#pendingRemoteCursors.clear();
              this.#dispatchRemoteCursors();
            }
          }
          this.#scheduler?.rescheduleIdle();
          this.#renderStatusBar();
          this.#notifyStatusListeners();
        },
        onPresence: (remoteDeviceId, ciphertext) => {
          void this.#handleIncomingPresence(remoteDeviceId, ciphertext);
        },
        onPresenceGone: (remoteDeviceId) => {
          const a = this.#remoteCursors.delete(remoteDeviceId);
          const b = this.#pendingRemoteCursors.delete(remoteDeviceId);
          if (a || b) this.#dispatchRemoteCursors();
        },
      });
      this.#session = {
        api, primaryApi, engine, vaultCrypto, vaultAdapter, filter, journal, storage, wake, presenceKey, lifecycle, release,
        masterKey: masterKey.slice(),
        credential,
        lastCheckpoint: initialCheckpoint,
        knownRemote: null,
      };
      this.#startCursorCleanup();
      this.#scheduler = new ForegroundScheduler({
        available: () => this.#available(),
        liveConnected: () => this.#session?.wake.connected ?? false,
        pace: () => this.effectivePace,
        synchronize: (fullScan, hints) => this.#synchronize(fullScan, hints),
      });
      this.#updateStatus(this.pendingBootstrap ? "Recovery kit confirmation required" : "Unlocked");
      this.#connectivity();
    } catch (error) {
      storage?.close();
      release();
      throw error;
    } finally {
      vaultKey.fill(0);
    }
  }

  async lock(clearSaved = true): Promise<void> {
    const session = this.#session;
    const deviceId = this.#profile?.deviceId;
    if (clearSaved && deviceId) {
      await clearUnlockedSession(deviceId).catch(() => {});
    }
    if (!session) return;
    this.#session = null;
    this.#progress = null;
    this.#stopCursorPresence();
    const scheduler = this.#scheduler;
    this.#scheduler = null;
    session.wake.stop();
    session.lifecycle.abort();
    this.#updateStatus("Locked");
    try { await scheduler?.dispose(); await session.engine.idle(); }
    finally {
      session.masterKey.fill(0);
      session.storage.close();
      session.release();
    }
  }

  async #synchronize(fullScan: boolean, hints?: SyncRunHints): Promise<void> {
    const session = this.#session;
    if (!session) return;
    this.#updateStatus("Syncing");
    try {
      const canSkipCatchUp = Boolean(
        hints?.skipCatchUpIfClean &&
        this.liveConnected &&
        session.lastCheckpoint !== null &&
        session.knownRemote !== null &&
        session.knownRemote.generation === session.lastCheckpoint.generation &&
        session.knownRemote.revision <= session.lastCheckpoint.revision,
      );
      await session.engine.sync({ fullScan, skipCatchUp: canSkipCatchUp });
      if (this.#session !== session) return;
      const state = await session.journal.read();
      session.lastCheckpoint = state.checkpoint;
      if (state.checkpoint) {
        if (!session.knownRemote || session.knownRemote.generation !== state.checkpoint.generation || state.checkpoint.revision > session.knownRemote.revision) {
          session.knownRemote = { ...state.checkpoint };
        }
      }
      const issues = state.issueList.length;
      this.#updateStatus(issues ? `Synced with ${issues} local ${issues === 1 ? "issue" : "issues"}` : "Up to date");
      if (this.#pendingRemoteCursors.size > 0) {
        let promoted = false;
        for (const leaf of this.app.workspace.getLeavesOfType("markdown")) {
          const md = leaf.view;
          if (!(md instanceof MarkdownView) || !md.file) continue;
          const hash = this.#hashMarkdownView(md);
          if (this.#promotePendingCursorsForPath(md.file.path, hash)) promoted = true;
        }
        if (promoted) this.#dispatchRemoteCursors();
      }
    } catch (error) {
      if (this.#session === session) this.#updateStatus(error instanceof IntegrityError ? "Authentication or integrity check failed" : "Sync paused. Review status.");
      throw error;
    }
  }

  async syncNow(): Promise<void> {
    if (!this.#scheduler) throw new Error("Unlock CloudSync in settings");
    if (this.pendingBootstrap) throw new Error("Save and confirm your recovery kit before starting sync");
    await this.#scheduler.syncNow(true);
  }

  async dismissIssues(): Promise<void> {
    if (!this.#session) throw new Error("Unlock CloudSync in settings");
    await this.#session.engine.dismissIssues();
    this.#notifiedConflicts.clear();
    const issues = (await this.#session.journal.read()).issueList.length;
    this.#updateStatus(issues ? `Synced with ${issues} local ${issues === 1 ? "issue" : "issues"}` : "Up to date");
  }

  async resumeHeldFile(fileId: string): Promise<void> {
    if (!this.#session) throw new Error("Unlock CloudSync in settings");
    await this.#session.engine.resumeHeldFile(fileId);
    await this.syncNow();
  }

  async missingLocalFiles() {
    if (!this.#session) return [];
    return this.#session.engine.missingLocalFiles();
  }

  async deletedFiles(): Promise<DeletedFileEntry[]> {
    if (!this.#session) return [];
    return this.#session.engine.deletedFiles();
  }

  async downloadVersionBytes(fileId: string, revision: number): Promise<{ path: string; bytes: Bytes } | null> {
    if (!this.#session) throw new Error("Unlock CloudSync in settings");
    return this.#session.engine.downloadVersionBytes(fileId, revision);
  }

  async readLocalFileText(path: string): Promise<string | null> {
    if (!this.#session) return null;
    const bytes = await this.#session.vaultAdapter.read(path);
    if (!bytes) return null;
    try {
      return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } catch {
      return null;
    }
  }

  async localFileExists(path: string): Promise<boolean> {
    if (!this.#session) return false;
    return (await this.#session.vaultAdapter.stat(path)) !== null;
  }

  async deleteMissingRemote(path: string): Promise<void> {
    if (!this.#session) throw new Error("Unlock CloudSync in settings");
    await this.#session.engine.observe({ kind: "delete", path });
    await this.syncNow();
  }

  async redownloadMissing(fileId: string): Promise<void> {
    if (!this.#session) throw new Error("Unlock CloudSync in settings");
    await this.#session.engine.redownloadFile(fileId);
    await this.syncNow();
  }

  async getStorageSummary(): Promise<VaultStorageSummary | null> {
    const session = this.#session;
    const profile = this.#profile;
    if (!session || !profile) return null;
    try {
      const [limits, { vaults }] = await Promise.all([
        session.api.limits(),
        session.primaryApi.listVaults(),
      ]);
      const match = vaults.find((v) => v.vaultId === profile.vaultId);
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

  // Owner credential & pairing helpers
  async saveOwnerCredential(passphrase: string, ownerCredential: string): Promise<void> {
    const profile = this.#profile;
    if (!profile) throw new Error("Set up a device first");
    const trimmed = ownerCredential.trim();
    const api = new VaultApi(profile.origin, trimmed, defaultObsidianTransport);
    await api.listDevices();
    const wrapped = await wrapOwnerCredential(profile.origin, passphrase, trimmed);
    const updated: DeviceProfile = { ...profile, ownerSecret: wrapped };
    await this.saveData(updated);
    this.#profile = updated;
    this.#notifyStatusListeners();
  }

  async removeOwnerCredential(): Promise<void> {
    const profile = this.#profile;
    if (!profile) return;
    const updated: DeviceProfile = { ...profile, ownerSecret: null };
    await this.saveData(updated);
    this.#profile = updated;
    this.#notifyStatusListeners();
  }

  async #resolveOwnerApi(passphrase: string, oneTimeOwnerCredential?: string): Promise<VaultApi> {
    const profile = this.#profile;
    if (!profile) throw new Error("Set up a device first");
    if (oneTimeOwnerCredential?.trim()) {
      return new VaultApi(profile.origin, oneTimeOwnerCredential.trim(), defaultObsidianTransport);
    }
    if (!profile.ownerSecret) throw new Error("Save your owner credential in Owner access or paste it once below");
    const ownerCredential = await unwrapOwnerCredential(profile.origin, passphrase, profile.ownerSecret);
    return new VaultApi(profile.origin, ownerCredential, defaultObsidianTransport);
  }

  async createPairingCode(passphrase: string, includeCurrentVault: boolean, oneTimeOwnerCredential?: string): Promise<{
    pairingCode: string;
    invitation: string;
    expiresAtMs: number;
    recoveryKit: string;
  }> {
    const session = this.#session;
    const profile = this.#profile;
    if (!session || !profile) throw new Error("Unlock CloudSync first");
    const ownerApi = await this.#resolveOwnerApi(passphrase, oneTimeOwnerCredential);
    const { invitation, expiresAtMs } = await ownerApi.issueInvitation();
    const primaryVaultId = profile.primaryVaultId ?? profile.vaultId;
    const recoveryKit = await createRecoveryKit(primaryVaultId, session.masterKey, passphrase);
    const pairingCode = createPairingBundle({
      origin: profile.origin,
      invitation,
      recoveryKit,
      ...(includeCurrentVault ? { vaultId: profile.vaultId } : {}),
    });
    return { pairingCode, invitation, expiresAtMs, recoveryKit };
  }

  async listConnectedDevices(passphrase: string, oneTimeOwnerCredential?: string): Promise<Device[]> {
    const ownerApi = await this.#resolveOwnerApi(passphrase, oneTimeOwnerCredential);
    const { devices } = await ownerApi.listDevices();
    return devices;
  }

  async revokeConnectedDevice(deviceId: string, passphrase: string, oneTimeOwnerCredential?: string): Promise<void> {
    const ownerApi = await this.#resolveOwnerApi(passphrase, oneTimeOwnerCredential);
    await ownerApi.revokeDevice(deviceId);
  }

  async rebindLocalScope(passphrase: string): Promise<void> {
    const profile = this.#profile;
    if (!profile || this.#busy || this.#session || !this.scopeMismatch) throw new Error("No moved vault profile needs rebinding");
    this.#busy = true;
    let secrets: { key: Bytes; credential: string } | undefined;
    let oldStorage: EncryptedIndexedJournal | undefined;
    let newStorage: EncryptedIndexedJournal | undefined;
    let release: (() => void) | undefined;
    try {
      secrets = await unlockDevice(profile, passphrase);
      const updated = await wrapDevice({
        origin: profile.origin,
        vaultId: profile.vaultId,
        ...(profile.primaryVaultId ? { primaryVaultId: profile.primaryVaultId } : {}),
        ...(profile.vaultName ? { vaultName: profile.vaultName } : {}),
        deviceId: profile.deviceId,
        ...(profile.deviceName ? { deviceName: profile.deviceName } : {}),
        localScope: this.#localScope(),
        ...(profile.stayUnlocked !== undefined ? { stayUnlocked: profile.stayUnlocked } : {}),
        ...(profile.ownerSecret !== undefined ? { ownerSecret: profile.ownerSecret } : {}),
        ...(profile.excludedFolders ? { excludedFolders: profile.excludedFolders } : {}),
        ...(profile.filters ? { filters: profile.filters } : {}),
        ...(profile.configSync ? { configSync: profile.configSync } : {}),
      }, passphrase, secrets.key, secrets.credential, profile.recoveryKit);
      release = await reserveDevice(profile.deviceId);
      const oldKey = await journalEncryptionKey(profile, secrets.key);
      oldStorage = await EncryptedIndexedJournal.open(profile.deviceId, oldKey);
      const oldJournal = new DurableJournal(oldStorage);
      const state = await oldJournal.read();
      oldStorage.close();
      oldStorage = undefined;
      const newKey = await journalEncryptionKey(updated, secrets.key);
      newStorage = await EncryptedIndexedJournal.open(updated.deviceId, newKey);
      const newJournal = new DurableJournal(newStorage);
      await newJournal.save(state);
      newStorage.close();
      newStorage = undefined;
      await this.saveData(updated);
      this.#profile = updated;
      release();
      release = undefined;
      await this.#activate(updated, secrets.key, secrets.credential, false);
    } finally {
      oldStorage?.close();
      newStorage?.close();
      release?.();
      secrets?.key.fill(0);
      this.#busy = false;
    }
  }

  async disconnectDevice(): Promise<void> {
    if (this.#busy) throw new Error("Wait for the current CloudSync action to finish");
    this.#busy = true;
    try {
      const deviceId = this.#profile?.deviceId;
      await this.lock(true);
      if (deviceId) await clearUnlockedSession(deviceId).catch(() => {});
      await this.saveData(null);
      this.#profile = null;
      this.#profileInvalid = false;
      this.#bootstrapConflict = false;
      this.#notifiedConflicts.clear();
      this.#updateStatus("Set up a device");
    } finally {
      this.#busy = false;
    }
  }

  #manualSync(): void {
    void this.syncNow().then(() => new Notice(`CloudSync · ${this.status}`), () => new IssuesModal(this.app, this).open());
  }

  async readState() {
    return await this.#session?.journal.read() ?? null;
  }

  async confirmRecovery(): Promise<void> {
    if (!this.#session) throw new Error("Unlock CloudSync in settings");
    await this.#session.engine.confirmRecovery();
    await this.syncNow();
  }

  async exportKit(passphrase: string): Promise<string> {
    if (!this.#session || !this.#profile) throw new Error("Unlock CloudSync in settings");
    const primaryVaultId = this.#profile.primaryVaultId ?? this.#profile.vaultId;
    return createRecoveryKit(primaryVaultId, this.#session.masterKey, passphrase);
  }

  pendingRecoveryKit(): string {
    if (!this.#session || !this.#profile?.recoveryKit) throw new Error("Unlock the pending device in settings");
    return this.#profile.recoveryKit;
  }

  async confirmInitialKey(): Promise<void> {
    const session = this.#session;
    const profile = this.#profile;
    if (!session || profile?.phase !== "bootstrap-pending" || this.#busy) throw new Error("No initial key is awaiting confirmation");
    this.#busy = true;
    try {
      await session.api.confirmKey(await session.vaultCrypto.bootstrapProof(), true);
      const localName = profile.vaultName ?? this.app.vault.getName();
      const encName = await encryptVaultName(session.masterKey, profile.vaultId, localName);
      await session.primaryApi.updateVaultName(profile.vaultId, encName).catch(() => {});
      const ready: DeviceProfile = { ...profile, phase: "ready", recoveryKit: null };
      await this.saveData(ready);
      this.#profile = ready;
      this.#bootstrapConflict = false;
      this.#updateStatus("Unlocked");
      this.#connectivity();
    } catch (error) {
      if (error instanceof ApiError && error.code === "key_conflict") {
        this.#bootstrapConflict = true;
        this.#updateStatus("Another device initialized this vault");
        throw new Error("Another device initialized this vault. Use its recovery kit to connect.");
      }
      throw error;
    } finally { this.#busy = false; }
  }

  async restartSetup(): Promise<void> {
    if (!this.pendingBootstrap || !this.#bootstrapConflict || this.#busy) throw new Error("No conflicting setup is available to restart");
    await this.lock(true);
    await this.saveData(null);
    this.#profile = null;
    this.#bootstrapConflict = false;
    this.#updateStatus("Set up a device");
  }

  #showVersions(initialPath?: string): void {
    if (!this.#session) { new Notice("Unlock CloudSync in settings"); return; }
    const active = initialPath ?? this.app.workspace.getActiveFile()?.path;
    new VersionsModal(this.app, this, active).open();
  }

  #showDeletedFiles(): void {
    if (!this.#session) { new Notice("Unlock CloudSync in settings"); return; }
    new DeletedFilesModal(this.app, this).open();
  }

  async retained(fileId: string, cursor: string | null) {
    const session = this.#session;
    if (!session) throw new Error("Unlock CloudSync in settings");
    const state = await session.journal.read();
    const page = await session.api.versions(fileId, cursor);
    if (page.generation !== state.checkpoint?.generation) throw new IntegrityError("History belongs to a different vault generation");
    const versions = [];
    for (const version of page.versions) {
      if (version.fileId !== fileId) throw new IntegrityError("History contains an unrelated file");
      versions.push({ ...version, path: (await session.vaultCrypto.authenticate(version)).path });
    }
    return { nextCursor: page.nextCursor, versions };
  }

  async restoreVersion(fileId: string, revision: number, destination?: string): Promise<void> {
    if (!this.#session) throw new Error("Unlock CloudSync in settings");
    await this.#session.engine.restoreFile(fileId, revision, destination);
    await this.syncNow();
  }

  async listActiveConflicts(): Promise<ConflictPair[]> {
    const session = this.#session;
    if (!session) return [];
    const state = await session.journal.read();
    const pairs: ConflictPair[] = [];
    const seen = new Set<string>();
    for (const issue of state.issueList) {
      if (issue.kind !== "conflict" || issue.paths.length !== 2) continue;
      const conflictCopy = issue.paths.find((p) => p.includes(" (CloudSync conflict "));
      const original = issue.paths.find((p) => p !== conflictCopy);
      if (!conflictCopy || !original || seen.has(conflictCopy)) continue;
      if (await this.localFileExists(original) && await this.localFileExists(conflictCopy)) {
        seen.add(conflictCopy);
        pairs.push({ originalPath: original, conflictPath: conflictCopy });
      }
    }
    return pairs;
  }

  async resolveConflict(
    originalPath: string,
    conflictPath: string,
    resolution: "keep-current" | "use-conflict" | "combine",
  ): Promise<void> {
    const session = this.#session;
    if (!session) throw new Error("Unlock CloudSync first");
    const originalFile = this.app.vault.getAbstractFileByPath(originalPath);
    const conflictFile = this.app.vault.getAbstractFileByPath(conflictPath);
    if (!(originalFile instanceof TFile) || !(conflictFile instanceof TFile)) {
      throw new Error("One of the conflict files no longer exists locally");
    }

    if (resolution === "use-conflict") {
      const bytes = await this.app.vault.readBinary(conflictFile);
      await this.app.vault.modifyBinary(originalFile, bytes);
    } else if (resolution === "combine") {
      const currentText = await this.app.vault.read(originalFile);
      const conflictText = await this.app.vault.read(conflictFile);
      const outcome = merge3("", currentText, conflictText, { local: "Current", remote: "Conflict Copy" });
      const combined = outcome.kind === "merged" ? outcome.text : outcome.markedText;
      await this.app.vault.modify(originalFile, combined);
    }

    await this.app.vault.trash(conflictFile, false);
    await this.dismissIssues();
    await this.syncNow();

    if (resolution === "combine") {
      const leaf = this.app.workspace.getLeaf(false);
      await leaf.openFile(originalFile);
    }
  }

  async openFilesSideBySide(leftPath: string, rightPath: string): Promise<void> {
    const leftFile = this.app.vault.getAbstractFileByPath(leftPath);
    const rightFile = this.app.vault.getAbstractFileByPath(rightPath);
    if (leftFile instanceof TFile) {
      await this.app.workspace.getLeaf(false).openFile(leftFile);
    }
    if (rightFile instanceof TFile) {
      await this.app.workspace.getLeaf("split").openFile(rightFile);
    }
  }

  async getHealthReport(): Promise<VaultHealthReport | null> {
    const session = this.#session;
    if (!session) return null;
    const [state, missing, conflicts, storage, localFiles] = await Promise.all([
      session.journal.read(),
      this.missingLocalFiles(),
      this.listActiveConflicts(),
      this.getStorageSummary(),
      session.vaultAdapter.list(),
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
      liveConnected: this.liveConnected,
      activePeers: this.activePeerCount,
      syncPace: this.syncPace,
      effectivePace: this.effectivePace,
      autoMergeEnabled: this.autoMergeEnabled,
      liveCursorsEnabled: this.liveCursorsEnabled,
    };
  }

  async forceFullRescan(): Promise<void> {
    if (!this.#session) throw new Error("Unlock CloudSync first");
    this.#session.engine.clearStatCache();
    await this.syncNow();
  }

  #startCursorCleanup(): void {
    if (this.#cursorCleanupTimer !== undefined) clearInterval(this.#cursorCleanupTimer);
    this.#cursorCleanupTimer = setInterval(() => {
      const now = Date.now();
      const staleCutoff = now - 20_000;
      const pendingFallbackCutoff = now - 4_000;
      let changed = false;
      for (const [id, cursor] of this.#remoteCursors) {
        if (cursor.updatedAt < staleCutoff) {
          this.#remoteCursors.delete(id);
          changed = true;
        }
      }
      for (const [id, pending] of this.#pendingRemoteCursors) {
        if (pending.updatedAt < staleCutoff) {
          this.#pendingRemoteCursors.delete(id);
        } else if (pending.updatedAt < pendingFallbackCutoff) {
          // If sync is paused or diverged for >4s, fall back to showing latest cursor position
          this.#pendingRemoteCursors.delete(id);
          this.#remoteCursors.set(id, pending);
          changed = true;
        }
      }
      if (changed) this.#dispatchRemoteCursors();
    }, 2_000);
  }

  #stopCursorPresence(): void {
    if (this.#cursorThrottleTimer !== undefined) {
      clearTimeout(this.#cursorThrottleTimer);
      this.#cursorThrottleTimer = undefined;
    }
    if (this.#cursorCleanupTimer !== undefined) {
      clearInterval(this.#cursorCleanupTimer);
      this.#cursorCleanupTimer = undefined;
    }
    this.#clearFastSaveTimers();
    this.#pendingCursor = null;
    this.#remoteCursors.clear();
    this.#pendingRemoteCursors.clear();
    this.#dispatchRemoteCursors();
  }

  #clearFastSaveTimers(): void {
    if (this.#fastSaveTimer !== undefined) {
      clearTimeout(this.#fastSaveTimer);
      this.#fastSaveTimer = undefined;
    }
    if (this.#fastSaveMaxTimer !== undefined) {
      clearTimeout(this.#fastSaveMaxTimer);
      this.#fastSaveMaxTimer = undefined;
    }
  }

  #scheduleFastSave(view: MarkdownView): void {
    const flush = () => {
      this.#clearFastSaveTimers();
      if (!this.#session || !this.liveConnected || !view.file) return;
      if (this.#session.vaultAdapter.isMutating(view.file.path)) return;
      void view.save().catch(() => {});
    };
    if (this.#fastSaveTimer !== undefined) clearTimeout(this.#fastSaveTimer);
    this.#fastSaveTimer = setTimeout(flush, 300);
    if (this.#fastSaveMaxTimer === undefined) {
      this.#fastSaveMaxTimer = setTimeout(flush, 700);
    }
  }

  #promotePendingCursorsForPath(path: string, localHash: string): boolean {
    let promoted = false;
    for (const [id, pending] of this.#pendingRemoteCursors) {
      if (pending.path === path && (!pending.docHash || pending.docHash === localHash)) {
        this.#pendingRemoteCursors.delete(id);
        this.#remoteCursors.set(id, pending);
        promoted = true;
      }
    }
    return promoted;
  }

  #hashEditorDoc(view: EditorView): string {
    const doc = view.state.doc;
    const cached = this.#docHashCache.get(doc);
    if (cached !== undefined) return cached;
    const hash = quickDocHashDoc(doc);
    this.#docHashCache.set(doc, hash);
    return hash;
  }

  #hashMarkdownView(view: MarkdownView): string {
    const cm = (view.editor as unknown as { cm?: EditorView }).cm;
    return cm ? this.#hashEditorDoc(cm) : quickDocHash(view.editor.getValue());
  }

  #localDocHashForPath(path: string): string | null {
    for (const leaf of this.app.workspace.getLeavesOfType("markdown")) {
      const view = leaf.view;
      if (!(view instanceof MarkdownView) || view.file?.path !== path) continue;
      return this.#hashMarkdownView(view);
    }
    return null;
  }

  #onEditorUpdate(view: EditorView, pos: LocalCursorPosition, docChanged: boolean): void {
    if (!this.#session) return;

    // 1. If this editor's text just updated (e.g. from incoming sync), immediately promote any matching held remote cursors!
    if (docChanged && this.#pendingRemoteCursors.size > 0) {
      for (const leaf of this.app.workspace.getLeavesOfType("markdown")) {
        const md = leaf.view;
        if (!(md instanceof MarkdownView) || !md.file) continue;
        const cm = (md.editor as unknown as { cm?: EditorView }).cm;
        if (cm !== view) continue;
        const hash = this.#hashEditorDoc(view);
        if (this.#promotePendingCursorsForPath(md.file.path, hash)) {
          queueMicrotask(() => this.#dispatchRemoteCursors());
        }
        break;
      }
    }

    if (!this.liveConnected) return;
    const activeView = this.app.workspace.getActiveViewOfType(MarkdownView);
    if (!activeView?.file) return;
    const activeCm = (activeView.editor as unknown as { cm?: EditorView }).cm;
    if (activeCm !== view) return;

    // 2. When another device is active (or user forced Always live), flush Obsidian's 2s auto-save buffer fast so text syncs in lockstep!
    if (docChanged && this.livePushBurstActive && !this.#session.vaultAdapter.isMutating(activeView.file.path)) {
      this.#scheduleFastSave(activeView);
    }

    if (!this.shouldSendLiveCursors) return;
    const docHash = this.#hashEditorDoc(view);
    this.#scheduleCursorSend(activeView.file.path, pos, docHash);
  }

  #broadcastCurrentCursor(): void {
    if (!this.#session || !this.shouldSendLiveCursors) return;
    const activeView = this.app.workspace.getActiveViewOfType(MarkdownView);
    if (!activeView?.file) {
      this.#scheduleCursorSend(null, { line: 0, ch: 0, endLine: 0, endCh: 0 });
      return;
    }
    const cursor = activeView.editor.getCursor("head");
    const anchor = activeView.editor.getCursor("anchor");
    const docHash = this.#hashMarkdownView(activeView);
    this.#scheduleCursorSend(activeView.file.path, {
      line: cursor.line,
      ch: cursor.ch,
      endLine: anchor.line,
      endCh: anchor.ch,
    }, docHash);
  }

  #onActiveLeafChange(): void {
    const activeView = this.app.workspace.getActiveViewOfType(MarkdownView);
    const nextPath = activeView?.file?.path ?? null;
    if (this.#lastActivePath !== null && this.#lastActivePath !== nextPath) {
      this.#scheduler?.flushLocal();
    }
    this.#lastActivePath = nextPath;
    if (activeView?.file) {
      const hash = this.#hashMarkdownView(activeView);
      this.#promotePendingCursorsForPath(activeView.file.path, hash);
    }
    this.#dispatchRemoteCursors();
    this.#broadcastCurrentCursor();
  }

  #scheduleCursorSend(path: string | null, pos: LocalCursorPosition, docHash?: string): void {
    this.#pendingCursor = { path, pos, ...(docHash ? { docHash } : {}) };
    const elapsed = Date.now() - this.#lastCursorSentAt;
    const delay = elapsed >= 150 ? 0 : 150 - elapsed;
    if (this.#cursorThrottleTimer !== undefined) return;
    this.#cursorThrottleTimer = setTimeout(() => {
      this.#cursorThrottleTimer = undefined;
      const pending = this.#pendingCursor;
      this.#pendingCursor = null;
      if (!pending || !this.#profile) return;
      this.#lastCursorSentAt = Date.now();
      void this.#sendPresenceNow({
        path: pending.path,
        line: pending.pos.line,
        ch: pending.pos.ch,
        endLine: pending.pos.endLine,
        endCh: pending.pos.endCh,
        deviceName: this.#profile.deviceName ?? defaultDeviceName(),
        ts: this.#lastCursorSentAt,
        ...(pending.docHash ? { docHash: pending.docHash } : {}),
      });
    }, delay);
  }

  async #sendPresenceNow(payload: PresencePayload): Promise<void> {
    const session = this.#session;
    const profile = this.#profile;
    if (!session || !profile || !session.wake.connected) return;
    try {
      const ciphertext = await sealPresence(session.presenceKey, profile.vaultId, profile.deviceId, payload);
      session.wake.sendPresence(ciphertext);
    } catch {
      // Presence is best-effort ephemeral telemetry
    }
  }

  async #handleIncomingPresence(remoteDeviceId: string, ciphertext: string): Promise<void> {
    const session = this.#session;
    const profile = this.#profile;
    if (!session || !profile || !this.liveCursorsEnabled) return;
    if (remoteDeviceId === profile.deviceId) return;
    const payload = await openPresence(session.presenceKey, profile.vaultId, remoteDeviceId, ciphertext);
    if (!payload) return;
    if (payload.path === null) {
      const a = this.#remoteCursors.delete(remoteDeviceId);
      const b = this.#pendingRemoteCursors.delete(remoteDeviceId);
      if (a || b) this.#dispatchRemoteCursors();
      return;
    }
    const cursor: RemoteCursor = {
      deviceId: remoteDeviceId,
      deviceName: payload.deviceName || `Device ${remoteDeviceId.slice(0, 6)}`,
      color: colorForDevice(remoteDeviceId),
      path: payload.path,
      line: payload.line,
      ch: payload.ch,
      ...(payload.endLine !== undefined ? { endLine: payload.endLine } : {}),
      ...(payload.endCh !== undefined ? { endCh: payload.endCh } : {}),
      ...(payload.docHash ? { docHash: payload.docHash } : {}),
      updatedAt: Date.now(),
    };

    const localHash = this.#localDocHashForPath(payload.path);
    if (payload.docHash && localHash !== null && payload.docHash !== localHash) {
      // Peer edited text that has not landed here yet; hold cursor until matching text arrives!
      this.#pendingRemoteCursors.set(remoteDeviceId, cursor);
      return;
    }

    this.#pendingRemoteCursors.delete(remoteDeviceId);
    this.#remoteCursors.set(remoteDeviceId, cursor);
    this.#dispatchRemoteCursors();
  }

  #dispatchRemoteCursors(): void {
    const enabled = this.liveCursorsEnabled && this.#session !== null;
    for (const leaf of this.app.workspace.getLeavesOfType("markdown")) {
      const view = leaf.view;
      if (!(view instanceof MarkdownView) || !view.file) continue;
      const cm = (view.editor as unknown as { cm?: EditorView }).cm;
      if (!cm) continue;
      const filePath = view.file.path;
      const matching = enabled
        ? [...this.#remoteCursors.values()].filter((c) => c.path === filePath)
        : [];
      try {
        cm.dispatch({ effects: setRemoteCursorsEffect.of(matching) });
      } catch {
        // Ignore if editor is detaching
      }
    }
  }
}
