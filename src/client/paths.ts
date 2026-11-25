import { classifySafeConfigPath } from "./filter.ts";

const encoder = new TextEncoder();
const reserved = /^(?:con|prn|aux|nul|conin\$|conout\$|(?:com|lpt)[1-9¹²³])(?:\.|$)/u;
const forbiddenCharacters = /[<>:"\\|?*\u0000-\u001f\u007f]/u;
const surrogate = /[\ud800-\udfff]/u;
const maximumSegmentBytes = 255;
const maximumPathBytes = 1024;

export type PathDecision = { kind: "included"; path: string; key: string } | { kind: "excluded" | "invalid" };

export function foldPath(path: string): string {
  return Array.from(path.normalize("NFC"), (character) => character.toLowerCase().toUpperCase().toLowerCase()).join("").normalize("NFC");
}

export interface PortablePathsOptions {
  allowSafeConfigSync?: boolean;
  configDir?: string;
}

export class PortablePaths {
  readonly #excluded: Set<string>;
  readonly #allowSafeConfigSync: boolean;
  readonly #configDir: string;

  constructor(excludedRoots: readonly string[] = [], options: PortablePathsOptions = {}) {
    this.#excluded = new Set([".obsidian", ".trash", ".cloudsync", ...excludedRoots].map(foldPath));
    this.#allowSafeConfigSync = options.allowSafeConfigSync ?? false;
    this.#configDir = options.configDir ?? ".obsidian";
  }

  inspect(input: string): PathDecision {
    if (surrogate.test(input)) return { kind: "invalid" };
    const path = input.normalize("NFC");
    const segments = path.split("/");
    const root = foldPath(segments[0] ?? "");
    if (this.#excluded.has(root)) {
      if (!this.#allowSafeConfigSync || classifySafeConfigPath(path, this.#configDir) === null) {
        return { kind: "excluded" };
      }
    }
    if (encoder.encode(path).byteLength > maximumPathBytes) return { kind: "invalid" };
    for (const segment of segments) {
      if (segment === "" || forbiddenCharacters.test(segment) || segment.startsWith(" ") || /[ .]$/.test(segment) ||
          reserved.test(foldPath(segment)) || encoder.encode(segment).byteLength > maximumSegmentBytes) {
        return { kind: "invalid" };
      }
    }
    return { kind: "included", path, key: foldPath(path) };
  }
}

export function pathsOverlap(first: string, second: string): boolean {
  return first === second || first.startsWith(`${second}/`) || second.startsWith(`${first}/`);
}

export function conflictPath(path: string, operationId: string, attempt: number): string {
  const slash = path.lastIndexOf("/");
  const directory = path.slice(0, slash + 1);
  const name = path.slice(slash + 1);
  const dot = name.lastIndexOf(".");
  const fixedSuffix = ` (CloudSync conflict ${operationId.slice(0, 8)}${attempt === 0 ? "" : `-${attempt}`})`;
  let extension = dot > 0 ? name.slice(dot) : "";
  let stem = dot > 0 ? name.slice(0, dot) : name;
  const limit = Math.min(maximumSegmentBytes, maximumPathBytes - encoder.encode(directory).byteLength);
  if (encoder.encode(fixedSuffix + extension).byteLength >= limit) extension = "";
  const characters = Array.from(stem);
  while (characters.length !== 0 && encoder.encode(characters.join("") + fixedSuffix + extension).byteLength > limit) characters.pop();
  stem = characters.join("");
  if (stem === "" || encoder.encode(fixedSuffix).byteLength >= limit) {
    return `CloudSync conflict ${operationId}${attempt === 0 ? "" : `-${attempt}`}${extension}`;
  }
  return directory + stem + fixedSuffix + extension;
}
