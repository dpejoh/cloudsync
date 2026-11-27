import { foldPath } from "./paths.ts";
import type { AttachmentFilters, ConfigSyncOptions } from "../plugin/key-wrap.ts";

const imageExtensions = new Set(["png", "jpg", "jpeg", "gif", "webp", "bmp", "svg", "ico", "heic", "avif", "tif", "tiff"]);
const pdfExtensions = new Set(["pdf"]);
const audioExtensions = new Set(["mp3", "wav", "ogg", "m4a", "flac", "aac", "opus", "wma"]);
const videoExtensions = new Set(["mp4", "mov", "mkv", "avi", "m4v", "ogv", "wmv", "webm"]);

const appearanceFiles = new Set(["appearance.json"]);
const hotkeyFiles = new Set(["hotkeys.json"]);
const coreSettingsFiles = new Set(["app.json", "core-plugins.json", "core-plugins-migration.json", "types.json"]);

function extensionOf(path: string): string {
  const slash = path.lastIndexOf("/");
  const name = path.slice(slash + 1);
  const dot = name.lastIndexOf(".");
  return dot > 0 ? name.slice(dot + 1).toLowerCase() : "";
}

export type ConfigSyncCategory = "appearance" | "snippets" | "hotkeys" | "coreSettings" | "pluginSettings";

export function classifySafeConfigPath(path: string, configDir = ".obsidian"): ConfigSyncCategory | null {
  const foldedDir = foldPath(configDir.replace(/^\/+|\/+$/g, ""));
  if (!foldedDir) return null;
  const folded = foldPath(path);
  const prefix = `${foldedDir}/`;
  if (!folded.startsWith(prefix)) return null;
  const rel = folded.slice(prefix.length);
  if (!rel || rel.includes("..")) return null;

  // Hard denylist: never sync workspace layouts, graph cache, caches, or CloudSync credentials.
  if (
    rel.startsWith("cache/") ||
    rel.startsWith("workspace") ||
    rel === "graph.json" ||
    rel === "community-plugins.json" ||
    rel.includes("cloudsync")
  ) {
    return null;
  }

  if (rel.startsWith("plugins/")) {
    const parts = rel.split("/");
    if (parts.length === 3 && parts[1] && parts[2] === "data.json") {
      return "pluginSettings";
    }
    return null;
  }

  if (appearanceFiles.has(rel)) return "appearance";
  if (rel.startsWith("themes/")) {
    const parts = rel.split("/");
    if (parts.length === 3 && (parts[2] === "theme.css" || parts[2] === "manifest.json")) {
      return "appearance";
    }
    return null;
  }
  if (rel.startsWith("snippets/")) {
    const parts = rel.split("/");
    if (parts.length === 2 && parts[1]!.endsWith(".css")) return "snippets";
    return null;
  }
  if (hotkeyFiles.has(rel)) return "hotkeys";
  if (coreSettingsFiles.has(rel)) return "coreSettings";
  return null;
}

export function normalizeExcludedFolders(folders: readonly string[]): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const raw of folders) {
    const cleaned = raw.trim().replace(/\\/g, "/").replace(/^\/+|\/+$/g, "");
    if (!cleaned) continue;
    const key = foldPath(cleaned);
    if (!seen.has(key)) {
      seen.add(key);
      result.push(cleaned);
    }
  }
  return result;
}

export type FilterDecision = { allowed: true } | { allowed: false; reason: string };

export class SyncFilter {
  readonly #configDir: string;
  #excludedKeys: string[];
  #filters: AttachmentFilters;
  #configSync: ConfigSyncOptions;

  constructor(options: {
    configDir?: string;
    excludedFolders?: readonly string[];
    filters?: AttachmentFilters;
    configSync?: ConfigSyncOptions;
  } = {}) {
    this.#configDir = options.configDir ?? ".obsidian";
    this.#excludedKeys = normalizeExcludedFolders(options.excludedFolders ?? []).map(foldPath);
    this.#filters = {
      images: options.filters?.images ?? true,
      pdfs: options.filters?.pdfs ?? true,
      audio: options.filters?.audio ?? true,
      video: options.filters?.video ?? true,
      maxFileSizeMb: options.filters?.maxFileSizeMb ?? 32,
    };
    this.#configSync = {
      appearance: options.configSync?.appearance ?? false,
      snippets: options.configSync?.snippets ?? false,
      hotkeys: options.configSync?.hotkeys ?? false,
      coreSettings: options.configSync?.coreSettings ?? false,
      pluginSettings: options.configSync?.pluginSettings ?? false,
    };
  }

  get configSync(): ConfigSyncOptions {
    return { ...this.#configSync };
  }

  get filters(): AttachmentFilters {
    return { ...this.#filters };
  }

  update(options: {
    excludedFolders?: readonly string[];
    filters?: AttachmentFilters;
    configSync?: ConfigSyncOptions;
  }): void {
    if (options.excludedFolders !== undefined) {
      this.#excludedKeys = normalizeExcludedFolders(options.excludedFolders).map(foldPath);
    }
    if (options.filters !== undefined) {
      this.#filters = { ...options.filters };
    }
    if (options.configSync !== undefined) {
      this.#configSync = { ...options.configSync };
    }
  }

  shouldSync(path: string, sizeBytes?: number): FilterDecision {
    const folded = foldPath(path);
    const configPrefix = `${foldPath(this.#configDir)}/`;
    if (folded.startsWith(configPrefix)) {
      const category = classifySafeConfigPath(path, this.#configDir);
      if (category === null) return { allowed: false, reason: "config_disallowed" };
      if (!this.#configSync[category]) return { allowed: false, reason: `config_sync_off:${category}` };
      return { allowed: true };
    }

    for (const prefix of this.#excludedKeys) {
      if (folded === prefix || folded.startsWith(`${prefix}/`)) {
        return { allowed: false, reason: "excluded_folder" };
      }
    }

    const ext = extensionOf(path);
    if (ext) {
      if (!this.#filters.images && imageExtensions.has(ext)) return { allowed: false, reason: "filter:images" };
      if (!this.#filters.pdfs && pdfExtensions.has(ext)) return { allowed: false, reason: "filter:pdfs" };
      if (!this.#filters.audio && audioExtensions.has(ext)) return { allowed: false, reason: "filter:audio" };
      if (!this.#filters.video && videoExtensions.has(ext)) return { allowed: false, reason: "filter:video" };
    }

    if (sizeBytes !== undefined && this.#filters.maxFileSizeMb > 0) {
      const limitBytes = this.#filters.maxFileSizeMb * 1024 * 1024;
      if (sizeBytes > limitBytes) return { allowed: false, reason: `max_size:${this.#filters.maxFileSizeMb}MB` };
    }

    return { allowed: true };
  }
}
