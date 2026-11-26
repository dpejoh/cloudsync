import { statfs } from "node:fs/promises";
import type { SqliteVaultStore } from "./sqlite-vault.ts";

export class NodeMetrics {
  readonly #requests = new Map<number, number>();
  readonly #vault: SqliteVaultStore;
  readonly #directory: string;

  constructor(vault: SqliteVaultStore, directory: string) {
    this.#vault = vault;
    this.#directory = directory;
  }

  observe(status: number): void {
    this.#requests.set(status, (this.#requests.get(status) ?? 0) + 1);
  }

  async responses(): Promise<string> {
    const stats = await statfs(this.#directory, { bigint: true });
    const { vaultRevision, observedCheckpointLag, backupAgeSeconds } = this.#vault.metrics(Date.now());
    const response = [...this.#requests].sort(([a], [b]) => a - b).map(([status, count]) => `cloudsync_http_requests_total{status="${status}"} ${count}`);
    return [...response, `cloudsync_vault_revision ${vaultRevision}`, `cloudsync_disk_available_bytes ${stats.bavail * stats.bsize}`,
      ...(observedCheckpointLag === null ? [] : [`cloudsync_observed_checkpoint_lag ${observedCheckpointLag}`]),
      ...(backupAgeSeconds === null ? [] : [`cloudsync_backup_age_seconds ${backupAgeSeconds}`]), ""].join("\n");
  }
}
