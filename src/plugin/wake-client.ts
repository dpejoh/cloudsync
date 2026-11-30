import { endpoints } from "../protocol/v1.ts";
import { isId } from "../protocol/validation.ts";

const pingIntervalMs = 45_000;
const pongTimeoutMs = 10_000;
const maxReconnectMs = 30_000;

export interface WakeSignal {
  revision: number;
  generation: string;
}

interface WakeClientOptions {
  origin: string;
  credential: string;
  vaultId?: string;
  username?: string;
  onWake: (signal: WakeSignal) => void;
  onStateChange?: (connected: boolean) => void;
  onPeersChange?: (count: number) => void;
  onPresence?: (deviceId: string, ciphertext: string) => void;
  onPresenceGone?: (deviceId: string) => void;
}

export class WakeClient {
  readonly #url: string;
  readonly #credential: string;
  readonly #onWake: (signal: WakeSignal) => void;
  readonly #onStateChange: ((connected: boolean) => void) | undefined;
  readonly #onPeersChange: ((count: number) => void) | undefined;
  readonly #onPresence: ((deviceId: string, ciphertext: string) => void) | undefined;
  readonly #onPresenceGone: ((deviceId: string) => void) | undefined;
  #socket: WebSocket | null = null;
  #pingTimer: ReturnType<typeof setInterval> | undefined;
  #pongTimer: ReturnType<typeof setTimeout> | undefined;
  #reconnectTimer: ReturnType<typeof setTimeout> | undefined;
  #active = false;
  #connected = false;
  #peerCount = 0;
  #attempts = 0;

  constructor(options: WakeClientOptions) {
    const wakePath = endpoints.forUser(options.username, endpoints.vaultEndpoint(options.vaultId, "/wake"));
    const parsed = new URL(wakePath, options.origin);
    if (parsed.protocol !== "https:") throw new Error("Wake transport requires HTTPS");
    parsed.protocol = "wss:";
    this.#url = parsed.toString();
    this.#credential = options.credential;
    this.#onWake = options.onWake;
    this.#onStateChange = options.onStateChange;
    this.#onPeersChange = options.onPeersChange;
    this.#onPresence = options.onPresence;
    this.#onPresenceGone = options.onPresenceGone;
  }

  get connected(): boolean {
    return this.#connected;
  }

  get peerCount(): number {
    return this.#peerCount;
  }

  sendPresence(ciphertext: string): void {
    if (!this.#connected || !this.#socket || this.#socket.readyState !== WebSocket.OPEN) return;
    try {
      this.#socket.send(JSON.stringify({ type: "presence", ciphertext }));
    } catch {
      // Ignore transient socket write error
    }
  }

  start(): void {
    if (this.#active) return;
    this.#active = true;
    this.#attempts = 0;
    this.#connect();
  }

  stop(): void {
    this.#active = false;
    this.#clearTimers();
    this.#setConnected(false);
    const socket = this.#socket;
    this.#socket = null;
    if (socket && socket.readyState <= WebSocket.OPEN) {
      try { socket.close(1000, "Client suspended"); } catch { /* ignore */ }
    }
  }

  #setConnected(value: boolean): void {
    if (!value) this.#setPeerCount(0);
    if (this.#connected === value) return;
    this.#connected = value;
    this.#onStateChange?.(value);
  }

  #setPeerCount(count: number): void {
    const normalized = Number.isSafeInteger(count) && count > 0 ? count : 0;
    if (this.#peerCount === normalized) return;
    this.#peerCount = normalized;
    this.#onPeersChange?.(normalized);
  }

  #clearTimers(): void {
    if (this.#pingTimer !== undefined) {
      clearInterval(this.#pingTimer);
      this.#pingTimer = undefined;
    }
    if (this.#pongTimer !== undefined) {
      clearTimeout(this.#pongTimer);
      this.#pongTimer = undefined;
    }
    if (this.#reconnectTimer !== undefined) {
      clearTimeout(this.#reconnectTimer);
      this.#reconnectTimer = undefined;
    }
  }

  #connect(): void {
    if (!this.#active || this.#socket !== null || typeof WebSocket !== "function") return;
    let socket: WebSocket;
    try {
      socket = new WebSocket(this.#url);
    } catch {
      this.#scheduleReconnect();
      return;
    }
    this.#socket = socket;

    socket.addEventListener("open", () => {
      if (this.#socket !== socket || !this.#active) {
        socket.close(1000);
        return;
      }
      socket.send(JSON.stringify({ type: "auth", credential: this.#credential }));
      this.#pingTimer = setInterval(() => {
        if (this.#socket !== socket || socket.readyState !== WebSocket.OPEN) return;
        try {
          socket.send("ping");
          if (this.#pongTimer !== undefined) clearTimeout(this.#pongTimer);
          this.#pongTimer = setTimeout(() => {
            if (this.#socket === socket) socket.close(4000, "Ping timeout");
          }, pongTimeoutMs);
        } catch {
          socket.close();
        }
      }, pingIntervalMs);
    });

    socket.addEventListener("message", (event) => {
      if (this.#socket !== socket || !this.#active) return;
      if (typeof event.data !== "string") return;
      if (event.data === "pong") {
        if (this.#pongTimer !== undefined) {
          clearTimeout(this.#pongTimer);
          this.#pongTimer = undefined;
        }
        return;
      }
      let parsed: unknown;
      try { parsed = JSON.parse(event.data); } catch { return; }
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return;
      const { type, revision, generation, deviceId, ciphertext, peers, count } = parsed as Record<string, unknown>;
      if (type === "peers" && typeof count === "number" && Number.isSafeInteger(count) && count >= 0) {
        this.#setPeerCount(count);
        return;
      }
      if (type === "presence" && isId(deviceId) && typeof ciphertext === "string") {
        this.#onPresence?.(deviceId, ciphertext);
        return;
      }
      if (type === "presence_gone" && isId(deviceId)) {
        this.#onPresenceGone?.(deviceId);
        return;
      }
      if ((type !== "ready" && type !== "changed") || typeof revision !== "number" ||
          !Number.isSafeInteger(revision) || revision < 0 || !isId(generation)) return;
      this.#attempts = 0;
      this.#setConnected(true);
      if (type === "ready" && typeof peers === "number" && Number.isSafeInteger(peers) && peers >= 0) {
        this.#setPeerCount(peers);
      }
      this.#onWake({ revision, generation });
    });

    const handleDisconnect = (code: number) => {
      if (this.#socket !== socket) return;
      this.#socket = null;
      this.#clearTimers();
      this.#setConnected(false);
      if (this.#active && code !== 1008) this.#scheduleReconnect();
    };

    socket.addEventListener("close", (event) => handleDisconnect(event.code));
    socket.addEventListener("error", () => {
      if (this.#socket === socket && socket.readyState <= WebSocket.OPEN) {
        try { socket.close(); } catch { /* ignore */ }
      }
    });
  }

  #scheduleReconnect(): void {
    if (!this.#active || this.#reconnectTimer !== undefined) return;
    this.#attempts++;
    const base = Math.min(maxReconnectMs, 1000 * 2 ** Math.min(5, this.#attempts - 1));
    const jitter = 0.75 + Math.random() * 0.5;
    this.#reconnectTimer = setTimeout(() => {
      this.#reconnectTimer = undefined;
      this.#connect();
    }, Math.round(base * jitter));
  }
}
