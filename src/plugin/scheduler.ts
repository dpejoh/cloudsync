import { ApiError } from "../client/api.ts";

const pollingActiveInterval = 15_000;
const pollingIdleInterval = 60_000;
const livePollInterval = 5 * 60_000;
const soloPollInterval = 15 * 60_000;
const ecoPollInterval = 30 * 60_000;
const quietWindow = 60_000;

const pollingLocalDebounce = 350;
const liveLocalDebounce = 100;
const soloLocalDebounce = 15_000;
const soloLocalMaxWait = 60_000;
const ecoLocalDebounce = 30_000;
const ecoLocalMaxWait = 120_000;

const fullScanInterval = 10 * 60_000;

export type EffectivePace = "live" | "solo" | "eco" | "polling";

export interface SyncRunHints {
  skipCatchUpIfClean?: boolean;
}

export function retryDelay(failures: number, random: number, retryAfterSeconds = 0): number {
  const jitter = 0.75 + Math.min(1, Math.max(0, random)) / 2;
  return Math.max(retryAfterSeconds * 1000, Math.min(pollingIdleInterval, 1000 * 2 ** Math.min(6, failures - 1) * jitter));
}

interface SchedulerOptions {
  available(): boolean;
  liveConnected?(): boolean;
  pace?(): EffectivePace;
  synchronize(fullScan: boolean, hints?: SyncRunHints): Promise<void>;
}

export class ForegroundScheduler {
  readonly #options: SchedulerOptions;
  #timer: ReturnType<typeof setTimeout> | undefined;
  #running: Promise<void> | undefined;
  #lastActivity = Date.now();
  #lastFullScan: number | null = null;
  #failures = 0;
  #retryAt = 0;
  #queued: "none" | "local" | "immediate" = "none";
  #scheduledReason: "poll" | "local" | "immediate" = "poll";
  #pendingLocalSince: number | null = null;
  #disposed = false;

  constructor(options: SchedulerOptions) {
    this.#options = options;
  }

  get hasPendingLocal(): boolean {
    return this.#pendingLocalSince !== null;
  }

  activity(): void {
    const now = Date.now();
    this.#lastActivity = now;
    if (this.#pendingLocalSince === null) this.#pendingLocalSince = now;
    const delay = this.#localDelay(now);
    this.#schedule(delay, "local");
  }

  flushLocal(): void {
    if (this.#pendingLocalSince === null) return;
    this.#lastActivity = Date.now();
    this.#schedule(0, "local");
  }

  refresh(): void {
    this.#lastActivity = Date.now();
    this.#schedule(0, "immediate");
  }

  rescheduleIdle(): void {
    if (this.#disposed || this.#running || this.#pendingLocalSince !== null) return;
    if (this.#timer !== undefined && this.#scheduledReason === "poll") {
      this.#schedule(this.#interval(), "poll");
    }
  }

  suspend(): void {
    if (this.#timer !== undefined) clearTimeout(this.#timer);
    this.#timer = undefined;
    this.#queued = "none";
    this.#scheduledReason = "poll";
  }

  async dispose(): Promise<void> {
    this.#disposed = true;
    this.#pendingLocalSince = null;
    this.suspend();
    await this.#running?.catch(() => {});
  }

  syncNow(forceFullScan = true, hints?: SyncRunHints): Promise<void> {
    if (this.#disposed || !this.#options.available()) return Promise.reject(new Error("Sync is paused while the vault is locked, hidden, or offline"));
    if (this.#running) return this.#running;
    this.suspend();
    const current = Date.now();
    if (this.#retryAt > current) {
      this.#schedule(this.#retryAt - current, hints?.skipCatchUpIfClean ? "local" : "immediate");
      return Promise.reject(new Error("CloudSync is waiting before retrying"));
    }
    this.#pendingLocalSince = null;
    const fullScan = forceFullScan || this.#lastFullScan === null || current - this.#lastFullScan >= fullScanInterval;
    const runHints: SyncRunHints = { skipCatchUpIfClean: !forceFullScan && Boolean(hints?.skipCatchUpIfClean) };
    this.#running = this.#options.synchronize(fullScan, runHints).then(() => {
      if (fullScan) this.#lastFullScan = Date.now();
      this.#failures = 0;
      this.#retryAt = 0;
    }, (error: unknown) => {
      this.#failures++;
      this.#retryAt = Date.now() + retryDelay(this.#failures, Math.random(), error instanceof ApiError ? error.retryAfterSeconds : undefined);
      throw error;
    }).finally(() => {
      this.#running = undefined;
      const queued = this.#queued;
      this.#queued = "none";
      if (queued === "immediate") {
        this.#schedule(0, "immediate");
      } else if (queued === "local") {
        this.#schedule(this.#localDelay(Date.now()), "local");
      } else if (this.#failures > 0) {
        this.#schedule(0, "immediate");
      } else {
        this.#schedule(this.#interval(), "poll");
      }
    });
    return this.#running;
  }

  #effectivePace(): EffectivePace {
    if (this.#options.pace) return this.#options.pace();
    return this.#options.liveConnected?.() ? "live" : "polling";
  }

  #localDelay(now: number): number {
    const pace = this.#effectivePace();
    if (pace === "live") return liveLocalDebounce;
    if (pace === "polling") return pollingLocalDebounce;
    const debounce = pace === "eco" ? ecoLocalDebounce : soloLocalDebounce;
    const maxWait = pace === "eco" ? ecoLocalMaxWait : soloLocalMaxWait;
    const elapsed = this.#pendingLocalSince === null ? 0 : Math.max(0, now - this.#pendingLocalSince);
    return Math.min(debounce, Math.max(0, maxWait - elapsed));
  }

  #interval(): number {
    const pace = this.#effectivePace();
    if (pace === "live") return livePollInterval;
    if (pace === "solo") return soloPollInterval;
    if (pace === "eco") return ecoPollInterval;
    const active = Date.now() - this.#lastActivity < quietWindow;
    return active ? pollingActiveInterval : pollingIdleInterval;
  }

  #schedule(milliseconds: number, urgency: "poll" | "local" | "immediate"): void {
    if (this.#disposed || !this.#options.available()) {
      this.suspend();
      return;
    }
    if (this.#running) {
      if (urgency === "immediate") this.#queued = "immediate";
      else if (urgency === "local" && this.#queued === "none") this.#queued = "local";
      return;
    }
    if (this.#timer !== undefined) clearTimeout(this.#timer);
    const reason = urgency === "immediate" || (this.#scheduledReason === "immediate" && urgency !== "poll")
      ? "immediate"
      : urgency;
    this.#scheduledReason = reason;
    const delay = Math.max(milliseconds, this.#retryAt - Date.now(), 0);
    this.#timer = setTimeout(() => {
      const firedReason = this.#scheduledReason;
      this.#timer = undefined;
      this.#scheduledReason = "poll";
      void this.syncNow(false, { skipCatchUpIfClean: firedReason === "local" }).catch(() => {});
    }, delay);
  }
}
