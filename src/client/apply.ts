import { IntegrityError, contentDigest } from "./crypto.ts";
import { protocolDefaults } from "../protocol/v1.ts";
import { report } from "./journal.ts";
import type { Bytes, Head, JournalState, ObservedFile, PendingIncoming } from "./journal.ts";
import { conflictPath, foldPath, pathsOverlap } from "./paths.ts";
import { observeFile } from "./vault.ts";
import type { LocalVault } from "./vault.ts";

export type ApplyPoint = "after_staging" | "during_replacement" | "before_checkpoint";

export type AutoMergeCallback = (path: string, localBytes: Bytes, remoteBytes: Bytes) => Promise<Bytes | null>;

export class IncomingApply {
  readonly #vault: LocalVault;
  readonly #state: JournalState;
  readonly #persist: () => Promise<void>;
  readonly #interrupt: (point: ApplyPoint) => void;
  readonly #tryAutoMerge: AutoMergeCallback | undefined;

  constructor(
    vault: LocalVault,
    state: JournalState,
    persist: () => Promise<void>,
    interrupt: (point: ApplyPoint) => void,
    tryAutoMerge?: AutoMergeCallback,
  ) {
    this.#vault = vault;
    this.#state = state;
    this.#persist = persist;
    this.#interrupt = interrupt;
    this.#tryAutoMerge = tryAutoMerge;
  }

  async apply(entry: PendingIncoming): Promise<Head> {
    const previous = this.#state.heads[entry.version.fileId];
    const hasPrevious = previous !== undefined && previous.digest !== null;
    const previousPath = hasPrevious ? previous.localPath : null;
    const destination = hasPrevious && previous.path === entry.path ? previous.localPath : entry.path;
    if (entry.bytes === null) {
      if (entry.mode === "change" && hasPrevious && previous.path !== entry.path) throw new IntegrityError("Tombstone path differs from the recorded file");
      const held = previousPath !== null && await this.#retire(entry, previousPath, previous?.digest ?? null);
      if (held && previousPath !== null && !this.#state.protectedFiles.includes(previousPath)) this.#state.protectedFiles.push(previousPath);
      return this.#head(entry, destination, held);
    }

    const clashes = (await this.#vault.list()).filter((path) => path !== destination && path !== previousPath && pathsOverlap(foldPath(path), foldPath(destination)));
    const remoteClashes = Object.entries(this.#state.heads).filter(([id, head]) => id !== entry.version.fileId &&
      head.digest !== null && pathsOverlap(foldPath(head.path), foldPath(entry.path))).map(([, { path }]) => path);
    if (clashes.length > 0 || remoteClashes.length > 0) {
      report(this.#state, "collision", [destination, ...clashes, ...remoteClashes]);
      await this.#conflict(entry, "incoming", destination, entry.bytes);
      return this.#head(entry, destination, true);
    }

    const knownDigest = destination === previousPath ? previous?.digest ?? null : null;
    const held = await this.#install(entry, destination, knownDigest, entry.bytes);
    if (previousPath !== null && previousPath !== destination) {
      if (!held) {
        const sourceHeld = await this.#retire(entry, previousPath, previous?.digest ?? null);
        if (sourceHeld && !this.#state.protectedFiles.includes(previousPath)) this.#state.protectedFiles.push(previousPath);
      } else if (!this.#state.protectedFiles.includes(previousPath)) {
        this.#state.protectedFiles.push(previousPath);
      }
    }
    return this.#head(entry, destination, held);
  }

  #head(entry: PendingIncoming, localPath: string, held: boolean): Head {
    return { path: entry.path, localPath, digest: entry.digest, versionId: entry.version.versionId, revision: entry.version.revision, held };
  }

  async #remember(entry: PendingIncoming, observation: ObservedFile | null): Promise<void> {
    if (observation === null || entry.previousBytes.some(({ path }) => path === observation.path)) return;
    entry.previousBytes.push(observation);
    await this.#persist();
  }

  async #install(entry: PendingIncoming, path: string, knownDigest: string | null, bytes: Bytes): Promise<boolean> {
    for (let attempt = 0; attempt < 8; attempt++) {
      if ((await this.#vault.size?.(path) ?? 0) > protocolDefaults.maxPlaintextFileBytes) break;
      const current = await observeFile(this.#vault, path);
      if (current?.digest === entry.digest) return false;
      await this.#remember(entry, current);
      if (current && (current.digest !== knownDigest || entry.recovery)) {
        if (current.digest !== knownDigest && knownDigest !== null && !entry.recovery && this.#tryAutoMerge) {
          const merged = await this.#tryAutoMerge(path, current.bytes, bytes);
          if (merged !== null) {
            const mergedDigest = await contentDigest(merged);
            const mergeResult = await this.#vault.replaceIfUnchanged(path, current.digest, merged);
            if (mergeResult === "changed") continue;
            if (mergeResult === "applied") {
              this.#interrupt("during_replacement");
              if ((await observeFile(this.#vault, path))?.digest === mergedDigest) return false;
              continue;
            }
          }
        }
        await this.#conflict(entry, `previous:${path}:${current.digest}`, path, current.bytes);
      }
      const result = current === null ? await this.#vault.createExclusive(path, bytes)
        : await this.#vault.replaceIfUnchanged(path, current.digest, bytes);
      if (result === "changed") continue;
      if (result === "unsupported") break;
      this.#interrupt("during_replacement");
      if ((await observeFile(this.#vault, path))?.digest === entry.digest) return false;
    }
    const initial = entry.previousBytes.find((observation) => observation.path === path);
    if (initial && ((await this.#vault.size?.(path) ?? 0) > protocolDefaults.maxPlaintextFileBytes ||
        (await observeFile(this.#vault, path))?.digest !== initial.digest)) {
      await this.#conflict(entry, `previous:${path}:${initial.digest}`, path, initial.bytes);
    }
    report(this.#state, "conflict", [path], "unsafe_replacement");
    await this.#conflict(entry, "incoming", path, bytes);
    return true;
  }

  async #retire(entry: PendingIncoming, path: string, knownDigest: string | null): Promise<boolean> {
    for (let attempt = 0; attempt < 8; attempt++) {
      if ((await this.#vault.size?.(path) ?? 0) > protocolDefaults.maxPlaintextFileBytes) break;
      const current = await observeFile(this.#vault, path);
      if (!current) return false;
      await this.#remember(entry, current);
      if (current.digest !== knownDigest || entry.recovery) await this.#conflict(entry, `previous:${path}:${current.digest}`, path, current.bytes);
      const result = await this.#vault.removeIfUnchanged(path, current.digest);
      if (result === "changed") continue;
      if (result === "unsupported") break;
      this.#interrupt("during_replacement");
      if (await this.#vault.read(path) === null) return false;
    }
    report(this.#state, "conflict", [path], "unsafe_removal");
    return true;
  }

  async #conflict(entry: PendingIncoming, purpose: string, original: string, bytes: Bytes): Promise<void> {
    const digest = await contentDigest(bytes);
    let reservation = entry.conflicts.find((candidate) => candidate.purpose === purpose);
    if (reservation?.written) return;
    for (let attempt = reservation?.attempt ?? 0; attempt < 100; attempt++) {
      const basename = original.slice(original.lastIndexOf("/") + 1);
      const path = conflictPath(attempt < 50 ? original : basename, entry.version.operationId, attempt);
      if ((await this.#vault.size?.(path) ?? 0) > protocolDefaults.maxPlaintextFileBytes) continue;
      const existing = await observeFile(this.#vault, path);
      if (existing !== null && (reservation?.path !== path || existing.digest !== digest)) continue;
      const shadowed = (await this.#vault.list()).some((item) => item !== path && pathsOverlap(foldPath(item), foldPath(path)));
      if (shadowed) continue;
      if (!reservation) {
        reservation = { purpose, path, digest, attempt, written: false };
        entry.conflicts.push(reservation);
      } else {
        Object.assign(reservation, { path, attempt });
      }
      await this.#persist();
      if (existing === null) {
        const result = await this.#vault.createExclusive(path, bytes);
        if (result === "changed") continue;
        if (result === "unsupported") throw new Error("Host cannot safely preserve the conflict");
      }
      if ((await observeFile(this.#vault, path))?.digest !== digest) continue;
      reservation.written = true;
      if (!this.#state.protectedFiles.includes(path)) this.#state.protectedFiles.push(path);
      report(this.#state, "conflict", [original, path]);
      await this.#persist();
      return;
    }
    throw new Error("Could not reserve a conflict path");
  }
}
