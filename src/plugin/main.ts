import { FileSystemAdapter, Notice, Platform, Plugin } from "obsidian";
import { ApiError, VaultApi, redeemDevice } from "../client/api.ts";
import type { VaultTransport } from "../client/api.ts";
import { IntegrityError, VaultCrypto } from "../client/crypto.ts";
import { DurableJournal } from "../client/journal.ts";
import type { Bytes } from "../client/journal.ts";
import { PortablePaths } from "../client/paths.ts";
import { Reconciler } from "../client/reconcile.ts";
import { EncryptedIndexedJournal } from "./indexed-journal.ts";
import {
  createRecoveryKit, journalEncryptionKey, newVaultKey, openRecoveryKit, parseProfile, serviceOrigin,
  unlockDevice, validatePassphrase, wrapDevice,
} from "./key-wrap.ts";
import type { DeviceProfile } from "./key-wrap.ts";
import { ObsidianVault, leafPaths } from "./obsidian-vault.ts";
import { ForegroundScheduler } from "./scheduler.ts";
import { CloudSyncSettings, IssuesModal, UnlockModal, VersionsModal } from "./ui.ts";

interface ActiveDevice {
  engine: Reconciler;
  api: VaultApi;
  vaultCrypto: VaultCrypto;
  vaultAdapter: ObsidianVault;
  journal: DurableJournal;
  storage: EncryptedIndexedJournal;
  lifecycle: AbortController;
  key: Bytes;
  release: () => void;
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

function authenticatedTransport(lifecycle: AbortSignal): VaultTransport {
  return (request) => {
    lifecycle.throwIfAborted();
    const signal = typeof AbortSignal.any === "function" ? AbortSignal.any([request.signal, lifecycle]) : request.signal;
    return fetch(new Request(request, { signal }));
  };
}

export default class CloudSyncPlugin extends Plugin {
  #profile: DeviceProfile | null = null;
  #profileInvalid = false;
  #session: ActiveDevice | null = null;
  #scheduler: ForegroundScheduler | null = null;
  #statusBar: HTMLElement | null = null;
  #status = "Locked";
  #busy = false;
  #unloading = false;
  #ready = false;
  #bootstrapConflict = false;

  get connected(): boolean { return this.#profile !== null; }
  get unlocked(): boolean { return this.#session !== null; }
  get invalidProfile(): boolean { return this.#profileInvalid; }
  get status(): string { return this.#status; }
  get pendingBootstrap(): boolean { return this.#profile?.phase === "bootstrap-pending"; }
  get bootstrapConflict(): boolean { return this.#bootstrapConflict; }
  get scopeMismatch(): boolean { return this.#profile !== null && this.#profile.localScope !== this.#localScope(); }
  get profileInfo(): { origin: string; vaultId: string; deviceId: string } | null {
    return this.#profile === null ? null : { origin: this.#profile.origin, vaultId: this.#profile.vaultId, deviceId: this.#profile.deviceId };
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
    this.addCommand({ id: "retained-versions", name: "View retained versions", callback: () => this.#showVersions() });
    this.addRibbonIcon("refresh-cw", "CloudSync status", () => this.#openPrimaryModal());
    this.app.workspace.onLayoutReady(() => {
      if (this.#unloading) return;
      this.#ready = true;
      this.#scheduler?.refresh();
    });
    this.registerDomEvent(document, "visibilitychange", () => this.#connectivity());
    this.registerDomEvent(window, "focus", () => this.#connectivity());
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

  #openPrimaryModal(): void {
    if (this.connected && !this.unlocked && !this.scopeMismatch && !this.invalidProfile) {
      new UnlockModal(this.app, this).open();
      return;
    }
    new IssuesModal(this.app, this).open();
  }

  onunload(): void {
    this.#unloading = true;
    void this.lock().catch(() => {});
  }

  #recordEvents(intents: Promise<void>[]): void {
    void Promise.all(intents).then(() => this.#scheduler?.activity(), () => this.#updateStatus("Could not record a local change"));
  }

  #available(): boolean {
    return this.#ready && !this.#unloading && this.#session !== null && !this.pendingBootstrap && document.visibilityState !== "hidden" && navigator.onLine;
  }

  #connectivity(): void {
    if (this.#available()) this.#scheduler?.refresh();
    else {
      this.#scheduler?.suspend();
      if (this.#session && this.#ready && !this.pendingBootstrap && !navigator.onLine) this.#updateStatus("Offline");
    }
  }

  #updateStatus(status: string): void {
    this.#status = status;
    this.#statusBar?.setText(`CloudSync · ${status}`);
  }

  #localScope(): string {
    const vault = this.app.vault;
    const identity = vault.adapter instanceof FileSystemAdapter ? vault.adapter.getBasePath() : vault.adapter.getName();
    return JSON.stringify([vault.getName(), vault.configDir, identity]);
  }

  async enroll(input: { origin: string; invitation: string; passphrase: string; kit: string | null }): Promise<string | null> {
    if (this.#profile !== null || this.#profileInvalid || this.#busy) throw new Error("This vault already has a CloudSync profile or setup is in progress");
    this.#busy = true;
    let key: Bytes | undefined;
    try {
      const origin = serviceOrigin(input.origin);
      validatePassphrase(input.passphrase);
      const recovery = input.kit === null ? null : await openRecoveryKit(input.kit, input.passphrase);
      key = recovery?.key ?? newVaultKey();
      const registration = await redeemDevice(origin, input.invitation.trim());
      if (recovery && recovery.vaultId !== registration.vaultId) throw new Error("The recovery kit belongs to a different vault");
      const api = new VaultApi(origin, registration.deviceCredential);
      if (recovery === null) {
        const initial = await api.snapshot(null, 1);
        if (initial.generation !== registration.generation || initial.revision !== 0 || initial.files.length !== 0 || initial.nextCursor !== null) {
          throw new Error("This service already has vault history. Connect with its recovery kit.");
        }
      } else {
        const verifier = await VaultCrypto.importKey(registration.vaultId, key, new PortablePaths());
        await api.confirmKey(await verifier.bootstrapProof(), false);
      }
      const kit = recovery === null ? await createRecoveryKit(registration.vaultId, key, input.passphrase) : null;
      const profile = await wrapDevice({ origin, vaultId: registration.vaultId, deviceId: registration.deviceId, localScope: this.#localScope() },
        input.passphrase, key, registration.deviceCredential, kit);
      await this.#activate(profile, key, registration.deviceCredential, true);
      return kit;
    } finally {
      key?.fill(0);
      this.#busy = false;
    }
  }

  async unlock(passphrase: string): Promise<void> {
    const profile = this.#profile;
    if (!profile || this.#busy || this.#session) throw new Error("CloudSync has no locked device available");
    this.#busy = true;
    let secrets;
    try {
      secrets = await unlockDevice(profile, passphrase);
      await this.#activate(profile, secrets.key, secrets.credential, false);
    } finally {
      secrets?.key.fill(0);
      this.#busy = false;
    }
  }

  async #activate(profile: DeviceProfile, key: Bytes, credential: string, first: boolean): Promise<void> {
    if (this.#unloading || profile.localScope !== this.#localScope()) throw new Error("This CloudSync profile belongs to a different local vault location");
    const release = await reserveDevice(profile.deviceId);
    let storage: EncryptedIndexedJournal | undefined;
    try {
      const vault = this.app.vault;
      const paths = new PortablePaths([vault.configDir]);
      const vaultCrypto = await VaultCrypto.importKey(profile.vaultId, key, paths);
      const journalKey = await journalEncryptionKey(profile, key);
      storage = await EncryptedIndexedJournal.open(profile.deviceId, journalKey);
      const previous = await storage.read();
      if (!first && previous === null) throw new Error("The local sync journal is missing. The vault is paused for recovery.");
      if (first && previous !== null) throw new Error("A journal already exists for this device");
      const journal = new DurableJournal(storage);
      if (first) {
        await journal.save(await journal.read());
        await this.saveData(profile);
        this.#profile = profile;
      } else await journal.read();
      if (this.#unloading) throw new Error("CloudSync was disabled during setup");
      const lifecycle = new AbortController();
      const api = new VaultApi(profile.origin, credential, authenticatedTransport(lifecycle.signal));
      const vaultAdapter = new ObsidianVault(vault);
      const engine = new Reconciler({ api, crypto: vaultCrypto, journal, vault: vaultAdapter, paths,
        interrupt: () => lifecycle.signal.throwIfAborted() });
      this.#session = { api, engine, vaultCrypto, vaultAdapter, journal, storage, lifecycle, release, key: key.slice() };
      this.#scheduler = new ForegroundScheduler({ available: () => this.#available(), synchronize: (fullScan) => this.#synchronize(fullScan) });
      this.#updateStatus(this.pendingBootstrap ? "Recovery kit confirmation required" : "Unlocked");
      this.#connectivity();
    } catch (error) {
      storage?.close();
      release();
      throw error;
    }
  }

  async lock(): Promise<void> {
    const session = this.#session;
    if (!session) return;
    this.#session = null;
    const scheduler = this.#scheduler;
    this.#scheduler = null;
    session.lifecycle.abort();
    this.#updateStatus("Locked");
    try { await scheduler?.dispose(); await session.engine.idle(); }
    finally {
      session.key.fill(0);
      session.storage.close();
      session.release();
    }
  }

  async #synchronize(fullScan: boolean): Promise<void> {
    const session = this.#session;
    if (!session) return;
    this.#updateStatus("Syncing");
    try {
      await session.engine.sync({ fullScan });
      if (this.#session !== session) return;
      const issues = (await session.journal.read()).issueList.length;
      this.#updateStatus(issues ? `Synced with ${issues} local ${issues === 1 ? "issue" : "issues"}` : "Up to date");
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
        deviceId: profile.deviceId,
        localScope: this.#localScope(),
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
      await this.lock();
      await this.saveData(null);
      this.#profile = null;
      this.#profileInvalid = false;
      this.#bootstrapConflict = false;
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
    return createRecoveryKit(this.#profile.vaultId, this.#session.key, passphrase);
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
    await this.lock();
    await this.saveData(null);
    this.#profile = null;
    this.#bootstrapConflict = false;
    this.#updateStatus("Set up a device");
  }

  #showVersions(): void {
    if (!this.#session) { new Notice("Unlock CloudSync in settings"); return; }
    new VersionsModal(this.app, this).open();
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
}
