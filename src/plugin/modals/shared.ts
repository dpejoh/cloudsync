import { encodeQr } from "../qr.ts";

const utf8Decoder = new TextDecoder("utf-8", { fatal: true });

export function formatError(error: unknown): string {
  const raw = error instanceof Error ? error.message : "CloudSync could not complete the request";
  if (raw === "totp_required") return "2FA is enabled on this account. Enter your 6-digit authenticator code.";
  if (raw === "totp_invalid") return "Invalid or already-used 6-digit 2FA code. Wait for the next code and try again.";
  if (raw === "unauthenticated") return "Incorrect username or password.";
  if (raw === "invitation_invalid") return "Invalid or expired invite code.";
  if (raw === "name_conflict") return "That username is already taken.";
  if (raw === "forbidden") return "Signups are closed on this server or this account is disabled.";
  if (raw === "limit_exceeded") return "This server has reached its user or storage limit.";
  return raw;
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function formatRelative(timestampMs: number | null | undefined): string {
  if (!timestampMs) return "never";
  const diffSec = Math.max(0, Math.floor((Date.now() - timestampMs) / 1000));
  if (diffSec < 60) return "just now";
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  return new Date(timestampMs).toLocaleDateString();
}

export function decodePreviewText(bytes: Uint8Array): string | null {
  if (bytes.byteLength > 512 * 1024) return null;
  try {
    return utf8Decoder.decode(bytes);
  } catch {
    return null;
  }
}

export function renderQrSvg(container: HTMLElement, text: string): void {
  const { size, modules } = encodeQr(text);
  const quiet = 4;
  const full = size + quiet * 2;
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", `0 0 ${full} ${full}`);
  svg.setAttribute("shape-rendering", "crispEdges");
  svg.classList.add("cs-qr-svg");

  const bg = document.createElementNS(ns, "rect");
  bg.setAttribute("width", String(full));
  bg.setAttribute("height", String(full));
  bg.setAttribute("fill", "#ffffff");
  svg.appendChild(bg);

  const parts: string[] = [];
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (modules[r * size + c]) {
        parts.push(`M${c + quiet},${r + quiet}h1v1h-1z`);
      }
    }
  }
  const path = document.createElementNS(ns, "path");
  path.setAttribute("d", parts.join(""));
  path.setAttribute("fill", "#000000");
  svg.appendChild(path);
  container.appendChild(svg);
}
