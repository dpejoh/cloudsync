import { MarkdownView } from "obsidian";
import type { App } from "obsidian";
import type { EditorView } from "@codemirror/view";
import { setRemoteCursorsEffect } from "./live-cursors.ts";
import type { LocalCursorPosition } from "./live-cursors.ts";
import { colorForDevice, openPresence, quickDocHash, quickDocHashDoc, sealPresence } from "./presence.ts";
import type { PresencePayload, RemoteCursor } from "./presence.ts";

export interface CursorPresenceContext {
  presenceKey: CryptoKey;
  vaultId: string;
  deviceId: string;
  deviceName: string;
  sendPresence(ciphertext: string): void;
}

export interface CursorControllerHost {
  readonly app: App;
  isUnlocked(): boolean;
  isLiveConnected(): boolean;
  isLiveCursorsEnabled(): boolean;
  isLivePushBurstActive(): boolean;
  shouldSendLiveCursors(): boolean;
  isMutating(path: string): boolean;
  getPresenceContext(): CursorPresenceContext | null;
  flushLocal(): void;
}

/** Coordinates ephemeral E2EE remote cursors and fast-save debounce while peers are online. */
export class CursorPresenceController {
  readonly #host: CursorControllerHost;
  readonly #remoteCursors = new Map<string, RemoteCursor>();
  readonly #pendingRemoteCursors = new Map<string, RemoteCursor>();
  readonly #docHashCache = new WeakMap<object, string>();
  #cursorThrottleTimer: ReturnType<typeof setTimeout> | undefined;
  #cursorCleanupTimer: ReturnType<typeof setInterval> | undefined;
  #fastSaveTimer: ReturnType<typeof setTimeout> | undefined;
  #fastSaveMaxTimer: ReturnType<typeof setTimeout> | undefined;
  #pendingCursor: { path: string | null; pos: LocalCursorPosition; docHash?: string } | null = null;
  #lastCursorSentAt = 0;
  #lastActivePath: string | null = null;

  constructor(host: CursorControllerHost) {
    this.#host = host;
  }

  startCleanup(): void {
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
      if (changed) this.dispatch();
    }, 2_000);
  }

  stop(): void {
    if (this.#cursorThrottleTimer !== undefined) {
      clearTimeout(this.#cursorThrottleTimer);
      this.#cursorThrottleTimer = undefined;
    }
    if (this.#cursorCleanupTimer !== undefined) {
      clearInterval(this.#cursorCleanupTimer);
      this.#cursorCleanupTimer = undefined;
    }
    this.clearFastSaveTimers();
    this.#pendingCursor = null;
    this.#remoteCursors.clear();
    this.#pendingRemoteCursors.clear();
    this.dispatch();
  }

  clearFastSaveTimers(): void {
    if (this.#fastSaveTimer !== undefined) {
      clearTimeout(this.#fastSaveTimer);
      this.#fastSaveTimer = undefined;
    }
    if (this.#fastSaveMaxTimer !== undefined) {
      clearTimeout(this.#fastSaveMaxTimer);
      this.#fastSaveMaxTimer = undefined;
    }
  }

  clearRemoteCursors(onlyIfNonEmpty = false): void {
    if (onlyIfNonEmpty && this.#remoteCursors.size === 0 && this.#pendingRemoteCursors.size === 0) return;
    this.#remoteCursors.clear();
    this.#pendingRemoteCursors.clear();
    this.dispatch();
  }

  removeDevice(remoteDeviceId: string): void {
    const a = this.#remoteCursors.delete(remoteDeviceId);
    const b = this.#pendingRemoteCursors.delete(remoteDeviceId);
    if (a || b) this.dispatch();
  }

  promoteAfterSync(): void {
    if (this.#pendingRemoteCursors.size === 0) return;
    let promoted = false;
    for (const leaf of this.#host.app.workspace.getLeavesOfType("markdown")) {
      const md = leaf.view;
      if (!(md instanceof MarkdownView) || !md.file) continue;
      const hash = this.#hashMarkdownView(md);
      if (this.#promotePendingCursorsForPath(md.file.path, hash)) promoted = true;
    }
    if (promoted) this.dispatch();
  }

  sendClearPresence(): void {
    const ctx = this.#host.getPresenceContext();
    if (!ctx) return;
    void this.#sendPresenceNow({
      path: null,
      line: 0,
      ch: 0,
      deviceName: ctx.deviceName,
      ts: Date.now(),
    });
  }

  onEditorUpdate(view: EditorView, pos: LocalCursorPosition, docChanged: boolean): void {
    if (!this.#host.isUnlocked()) return;

    // 1. If this editor's text just updated (e.g. from incoming sync), promote any matching held remote cursors.
    if (docChanged && this.#pendingRemoteCursors.size > 0) {
      for (const leaf of this.#host.app.workspace.getLeavesOfType("markdown")) {
        const md = leaf.view;
        if (!(md instanceof MarkdownView) || !md.file) continue;
        const cm = (md.editor as unknown as { cm?: EditorView }).cm;
        if (cm !== view) continue;
        const hash = this.#hashEditorDoc(view);
        if (this.#promotePendingCursorsForPath(md.file.path, hash)) {
          queueMicrotask(() => this.dispatch());
        }
        break;
      }
    }

    if (!this.#host.isLiveConnected()) return;
    const activeView = this.#host.app.workspace.getActiveViewOfType(MarkdownView);
    if (!activeView?.file) return;
    const activeCm = (activeView.editor as unknown as { cm?: EditorView }).cm;
    if (activeCm !== view) return;

    // 2. When another device is active (or user forced Always live), flush Obsidian's 2s auto-save buffer fast.
    if (docChanged && this.#host.isLivePushBurstActive() && !this.#host.isMutating(activeView.file.path)) {
      this.#scheduleFastSave(activeView);
    }

    if (!this.#host.shouldSendLiveCursors()) return;
    const docHash = this.#hashEditorDoc(view);
    this.#scheduleCursorSend(activeView.file.path, pos, docHash);
  }

  broadcastCurrentCursor(): void {
    if (!this.#host.isUnlocked() || !this.#host.shouldSendLiveCursors()) return;
    const activeView = this.#host.app.workspace.getActiveViewOfType(MarkdownView);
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

  onActiveLeafChange(): void {
    const activeView = this.#host.app.workspace.getActiveViewOfType(MarkdownView);
    const nextPath = activeView?.file?.path ?? null;
    if (this.#lastActivePath !== null && this.#lastActivePath !== nextPath) {
      this.#host.flushLocal();
    }
    this.#lastActivePath = nextPath;
    if (activeView?.file) {
      const hash = this.#hashMarkdownView(activeView);
      this.#promotePendingCursorsForPath(activeView.file.path, hash);
    }
    this.dispatch();
    this.broadcastCurrentCursor();
  }

  async handleIncoming(remoteDeviceId: string, ciphertext: string): Promise<void> {
    const ctx = this.#host.getPresenceContext();
    if (!ctx || !this.#host.isLiveCursorsEnabled()) return;
    if (remoteDeviceId === ctx.deviceId) return;
    const payload = await openPresence(ctx.presenceKey, ctx.vaultId, remoteDeviceId, ciphertext);
    if (!payload) return;
    if (payload.path === null) {
      this.removeDevice(remoteDeviceId);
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
      // Peer edited text that has not landed here yet; hold cursor until matching text arrives.
      this.#pendingRemoteCursors.set(remoteDeviceId, cursor);
      return;
    }

    this.#pendingRemoteCursors.delete(remoteDeviceId);
    this.#remoteCursors.set(remoteDeviceId, cursor);
    this.dispatch();
  }

  dispatch(): void {
    const enabled = this.#host.isLiveCursorsEnabled() && this.#host.isUnlocked();
    for (const leaf of this.#host.app.workspace.getLeavesOfType("markdown")) {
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

  #scheduleFastSave(view: MarkdownView): void {
    const flush = () => {
      this.clearFastSaveTimers();
      if (!this.#host.isUnlocked() || !this.#host.isLiveConnected() || !view.file) return;
      if (this.#host.isMutating(view.file.path)) return;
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
    for (const leaf of this.#host.app.workspace.getLeavesOfType("markdown")) {
      const view = leaf.view;
      if (!(view instanceof MarkdownView) || view.file?.path !== path) continue;
      return this.#hashMarkdownView(view);
    }
    return null;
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
      const ctx = this.#host.getPresenceContext();
      if (!pending || !ctx) return;
      this.#lastCursorSentAt = Date.now();
      void this.#sendPresenceNow({
        path: pending.path,
        line: pending.pos.line,
        ch: pending.pos.ch,
        endLine: pending.pos.endLine,
        endCh: pending.pos.endCh,
        deviceName: ctx.deviceName,
        ts: this.#lastCursorSentAt,
        ...(pending.docHash ? { docHash: pending.docHash } : {}),
      });
    }, delay);
  }

  async #sendPresenceNow(payload: PresencePayload): Promise<void> {
    const ctx = this.#host.getPresenceContext();
    if (!ctx || !this.#host.isLiveConnected()) return;
    try {
      const ciphertext = await sealPresence(ctx.presenceKey, ctx.vaultId, ctx.deviceId, payload);
      ctx.sendPresence(ciphertext);
    } catch {
      // Presence is best-effort ephemeral telemetry
    }
  }
}
