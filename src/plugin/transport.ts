import { Platform, requestUrl } from "obsidian";
import type { VaultTransport } from "../client/api.ts";

export async function reserveDevice(deviceId: string): Promise<() => void> {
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

export const defaultObsidianTransport = obsidianTransport();

export function authenticatedTransport(lifecycle: AbortSignal): VaultTransport {
  return obsidianTransport(lifecycle);
}

export function defaultDeviceName(): string {
  if (Platform.isAndroidApp) return "Android";
  if (Platform.isIosApp) return "iOS";
  if (Platform.isMacOS) return "Mac";
  if (Platform.isWin) return "Windows";
  if (Platform.isLinux) return "Linux";
  return "Obsidian Device";
}
