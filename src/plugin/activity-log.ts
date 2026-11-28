export type ActivityKind =
  | "upload"
  | "download"
  | "rename"
  | "delete"
  | "restore"
  | "conflict"
  | "skip"
  | "error"
  | "wake"
  | "info";

export interface ActivityEvent {
  timestamp: number;
  kind: ActivityKind;
  path?: string;
  detail?: string;
  bytes?: number;
}

const encoder = new TextEncoder();

async function hashPath(path: string): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(path)));
  const hex = Array.from(digest.slice(0, 6), (b) => b.toString(16).padStart(2, "0")).join("");
  const slash = path.lastIndexOf("/");
  const name = path.slice(slash + 1);
  const dot = name.lastIndexOf(".");
  const ext = dot > 0 && dot < name.length - 1 ? name.slice(dot) : "";
  return `<file:${hex}${ext}>`;
}

function formatBytes(bytes: number | undefined): string {
  if (bytes === undefined) return "";
  if (bytes < 1024) return ` (${bytes} B)`;
  if (bytes < 1024 * 1024) return ` (${(bytes / 1024).toFixed(1)} KB)`;
  return ` (${(bytes / (1024 * 1024)).toFixed(2)} MB)`;
}

export class ActivityLog {
  readonly #maxEntries: number;
  readonly #entries: ActivityEvent[] = [];

  constructor(maxEntries = 500) {
    this.#maxEntries = maxEntries;
  }

  record(event: Omit<ActivityEvent, "timestamp">): void {
    this.#entries.push({ ...event, timestamp: Date.now() });
    if (this.#entries.length > this.#maxEntries) {
      this.#entries.splice(0, this.#entries.length - this.#maxEntries);
    }
  }

  entries(): readonly ActivityEvent[] {
    return this.#entries;
  }

  clear(): void {
    this.#entries.length = 0;
  }

  formatFull(): string {
    return this.#entries.map((entry) => {
      const ts = new Date(entry.timestamp).toISOString();
      const parts = [`[${ts}]`, entry.kind.toUpperCase()];
      if (entry.path) parts.push(entry.path);
      if (entry.detail) parts.push(`(${entry.detail})`);
      return parts.join(" ") + formatBytes(entry.bytes);
    }).join("\n");
  }

  async formatRedacted(): Promise<string> {
    const lines: string[] = [];
    for (const entry of this.#entries) {
      const ts = new Date(entry.timestamp).toISOString();
      const parts = [`[${ts}]`, entry.kind.toUpperCase()];
      if (entry.path) parts.push(await hashPath(entry.path));
      if (entry.detail) parts.push(`(${entry.detail})`);
      lines.push(parts.join(" ") + formatBytes(entry.bytes));
    }
    return lines.join("\n");
  }
}
