import { sha256 } from "@noble/hashes/sha2.js";
import { TFile, TFolder } from "obsidian";
import type { TAbstractFile, Vault } from "obsidian";
import { base64url } from "../client/crypto.ts";
import { classifySafeConfigPath } from "../client/filter.ts";
import type { Bytes } from "../client/journal.ts";
import type { FileStat, LocalResult, LocalVault } from "../client/vault.ts";
import type { ConfigSyncOptions } from "./key-wrap.ts";

class FileChanged extends Error {}

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const textExtensions = new Set([
  "md", "canvas", "txt", "json", "csv", "css", "svg", "xml", "yaml", "yml", "html", "htm", "excalidraw",
]);

function bytesEqual(left: Uint8Array, right: Uint8Array): boolean {
  if (left.byteLength !== right.byteLength) return false;
  for (let i = 0; i < left.byteLength; i++) {
    if (left[i] !== right[i]) return false;
  }
  return true;
}

export function leafPaths(file: TAbstractFile): string[] {
  if (file instanceof TFile) return [file.path];
  if (file instanceof TFolder) return file.children.flatMap(leafPaths);
  return [];
}

export class ObsidianVault implements LocalVault {
  readonly #vault: Vault;
  readonly #configSync: (() => ConfigSyncOptions) | undefined;
  readonly #mutating = new Map<string, number>();

  constructor(vault: Vault, configSync?: () => ConfigSyncOptions) {
    this.#vault = vault;
    this.#configSync = configSync;
  }

  isMutating(path: string): boolean {
    return (this.#mutating.get(path) ?? 0) > 0;
  }

  #isConfigPath(path: string): boolean {
    return path.startsWith(`${this.#vault.configDir}/`);
  }

  async #trackMutation<T>(path: string, operation: () => Promise<T>): Promise<T> {
    this.#mutating.set(path, (this.#mutating.get(path) ?? 0) + 1);
    try {
      return await operation();
    } finally {
      const remaining = (this.#mutating.get(path) ?? 1) - 1;
      if (remaining <= 0) this.#mutating.delete(path);
      else this.#mutating.set(path, remaining);
    }
  }

  async #listSafeConfigFiles(options: ConfigSyncOptions): Promise<string[]> {
    const dir = this.#vault.configDir;
    const candidates: string[] = [];
    const adapter = this.#vault.adapter;
    const addIfExists = async (rel: string) => {
      const full = `${dir}/${rel}`;
      if (await adapter.exists(full)) candidates.push(full);
    };

    if (options.appearance) {
      await addIfExists("appearance.json");
      const themesDir = `${dir}/themes`;
      if (await adapter.exists(themesDir)) {
        try {
          const listing = await adapter.list(themesDir);
          for (const folder of listing.folders) {
            for (const leaf of ["theme.css", "manifest.json"]) {
              const candidate = `${folder}/${leaf}`;
              if (await adapter.exists(candidate)) candidates.push(candidate);
            }
          }
        } catch {
          // Ignore unreadable themes dir
        }
      }
    }
    if (options.snippets) {
      const snippetsDir = `${dir}/snippets`;
      if (await adapter.exists(snippetsDir)) {
        try {
          const listing = await adapter.list(snippetsDir);
          for (const file of listing.files) {
            if (classifySafeConfigPath(file, dir) === "snippets") candidates.push(file);
          }
        } catch {
          // Ignore unreadable snippets dir
        }
      }
    }
    if (options.hotkeys) {
      await addIfExists("hotkeys.json");
    }
    if (options.coreSettings) {
      for (const name of ["app.json", "core-plugins.json", "core-plugins-migration.json", "types.json"]) {
        await addIfExists(name);
      }
    }
    if (options.pluginSettings) {
      const pluginsDir = `${dir}/plugins`;
      if (await adapter.exists(pluginsDir)) {
        try {
          const listing = await adapter.list(pluginsDir);
          for (const folder of listing.folders) {
            const candidate = `${folder}/data.json`;
            if (classifySafeConfigPath(candidate, dir) === "pluginSettings" && await adapter.exists(candidate)) {
              candidates.push(candidate);
            }
          }
        } catch {
          // Ignore unreadable plugins dir
        }
      }
    }
    return candidates;
  }

  async list(): Promise<string[]> {
    const files = this.#vault.getFiles().map(({ path }) => path);
    const configOptions = this.#configSync?.();
    if (configOptions && (configOptions.appearance || configOptions.snippets || configOptions.hotkeys || configOptions.coreSettings || configOptions.pluginSettings)) {
      const configFiles = await this.#listSafeConfigFiles(configOptions);
      files.push(...configFiles);
    }
    return files;
  }

  async stat(path: string): Promise<FileStat | null> {
    const entry = this.#vault.getAbstractFileByPath(path);
    if (entry instanceof TFile) return { size: entry.stat.size, mtimeMs: entry.stat.mtime };
    const status = await this.#vault.adapter.stat(path);
    return status?.type === "file" ? { size: status.size, mtimeMs: status.mtime } : null;
  }

  async size(path: string): Promise<number | null> {
    const status = await this.stat(path);
    return status === null ? null : status.size;
  }

  async read(path: string): Promise<Bytes | null> {
    if (this.#isConfigPath(path)) {
      if (!(await this.#vault.adapter.exists(path))) return null;
      return new Uint8Array(await this.#vault.adapter.readBinary(path));
    }
    const entry = this.#vault.getAbstractFileByPath(path);
    if (entry instanceof TFile) return new Uint8Array(await this.#vault.readBinary(entry));
    if (!(entry instanceof TFolder) && await this.#vault.adapter.exists(path)) throw new Error("The local path is occupied or unavailable");
    return null;
  }

  async #makeAdapterParents(segments: string[]): Promise<boolean> {
    let path = "";
    for (const segment of segments) {
      path = path === "" ? segment : `${path}/${segment}`;
      const existing = await this.#vault.adapter.stat(path);
      if (existing) {
        if (existing.type !== "folder") return false;
        continue;
      }
      await this.#vault.adapter.mkdir(path);
    }
    return true;
  }

  async createExclusive(path: string, bytes: Bytes): Promise<LocalResult> {
    const segments = path.split("/");
    if (this.#isConfigPath(path)) {
      if (!(await this.#makeAdapterParents(segments.slice(0, -1)))) return "unsupported";
      if (await this.#vault.adapter.exists(path)) return "changed";
      return this.#trackMutation<LocalResult>(path, async () => {
        await this.#vault.adapter.writeBinary(path, bytes.slice().buffer);
        return "applied";
      });
    }
    if (!(await this.#makeParents(segments.slice(0, -1)))) return "unsupported";
    if (this.#vault.getAbstractFileByPath(path) || await this.#vault.adapter.exists(path)) return "changed";
    return this.#trackMutation(path, async () => {
      try {
        await this.#vault.createBinary(path, bytes.slice().buffer);
        return "applied";
      } catch (error) {
        if (this.#vault.getAbstractFileByPath(path) || await this.#vault.adapter.exists(path)) return "changed";
        throw error;
      }
    });
  }

  async #makeParents(segments: string[]): Promise<boolean> {
    let path = "";
    for (const segment of segments) {
      path = path === "" ? segment : `${path}/${segment}`;
      let parent = this.#vault.getAbstractFileByPath(path);
      if (!parent) {
        if (await this.#vault.adapter.exists(path)) return false;
        try { parent = await this.#vault.createFolder(path); }
        catch (error) {
          parent = this.#vault.getAbstractFileByPath(path);
          if (!parent && !await this.#vault.adapter.exists(path)) throw error;
        }
      }
      if (!(parent instanceof TFolder)) return false;
    }
    return true;
  }

  async replaceIfUnchanged(path: string, expectedDigest: string, bytes: Bytes): Promise<LocalResult> {
    if (this.#isConfigPath(path)) {
      if (!(await this.#vault.adapter.exists(path))) return "changed";
      return this.#trackMutation(path, async () => {
        const before = await this.#vault.adapter.stat(path);
        const current = new Uint8Array(await this.#vault.adapter.readBinary(path));
        if (base64url(sha256(current)) !== expectedDigest) return "changed";
        const after = await this.#vault.adapter.stat(path);
        if (before && after && (before.mtime !== after.mtime || before.size !== after.size)) return "changed";
        await this.#vault.adapter.writeBinary(path, bytes.slice().buffer);
        return "applied";
      });
    }
    const file = this.#vault.getAbstractFileByPath(path);
    if (!(file instanceof TFile)) return "changed";
    if (textExtensions.has(file.extension.toLowerCase())) {
      let replacement: string | undefined;
      try {
        const candidate = decoder.decode(bytes);
        if (bytesEqual(encoder.encode(candidate), bytes)) {
          replacement = candidate;
        }
      } catch {
        replacement = undefined;
      }
      if (replacement !== undefined) {
        const nextText = replacement;
        return this.#trackMutation(path, async () => {
          try {
            await this.#vault.process(file, (current) => {
              if (file.path !== path || base64url(sha256(encoder.encode(current))) !== expectedDigest) throw new FileChanged();
              return nextText;
            });
            return "applied";
          } catch (error) {
            if (error instanceof FileChanged || file.path !== path || this.#vault.getAbstractFileByPath(path) !== file) return "changed";
            throw error;
          }
        });
      }
    }
    return this.#trackMutation(path, async () => {
      const beforeMtime = file.stat.mtime;
      const beforeSize = file.stat.size;
      const current = new Uint8Array(await this.#vault.readBinary(file));
      if (file.path !== path || this.#vault.getAbstractFileByPath(path) !== file) return "changed";
      if (base64url(sha256(current)) !== expectedDigest) return "changed";
      if (file.stat.mtime !== beforeMtime || file.stat.size !== beforeSize) return "changed";
      try {
        await this.#vault.modifyBinary(file, bytes.slice().buffer);
        return "applied";
      } catch (error) {
        if (file.path !== path || this.#vault.getAbstractFileByPath(path) !== file) return "changed";
        throw error;
      }
    });
  }

  async removeIfUnchanged(path: string, expectedDigest: string): Promise<LocalResult> {
    if (this.#isConfigPath(path)) {
      if (!(await this.#vault.adapter.exists(path))) return "changed";
      return this.#trackMutation(path, async () => {
        const current = new Uint8Array(await this.#vault.adapter.readBinary(path));
        if (base64url(sha256(current)) !== expectedDigest) return "changed";
        await this.#vault.adapter.remove(path);
        return "applied";
      });
    }
    const file = this.#vault.getAbstractFileByPath(path);
    if (!(file instanceof TFile)) return "changed";
    return this.#trackMutation(path, async () => {
      const beforeMtime = file.stat.mtime;
      const beforeSize = file.stat.size;
      const current = new Uint8Array(await this.#vault.readBinary(file));
      if (file.path !== path || this.#vault.getAbstractFileByPath(path) !== file) return "changed";
      if (base64url(sha256(current)) !== expectedDigest) return "changed";
      if (file.stat.mtime !== beforeMtime || file.stat.size !== beforeSize) return "changed";
      try {
        await this.#vault.trash(file, false);
        return "applied";
      } catch (error) {
        if (file.path !== path || this.#vault.getAbstractFileByPath(path) !== file) return "changed";
        throw error;
      }
    });
  }
}
