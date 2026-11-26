# VPS installation and recovery

The Compose layout uses a private backend network, a dedicated data bind mount, a read-only root filesystem and an unprivileged writer. Caddy is a separately configured HTTPS proxy with dedicated writable certificate directories. The only public ports are HTTPS and the HTTP redirect. The only proxied paths are `/v1/*`. Build and verify deployment artifacts in a private environment before exposing a host.

## Clean installation

1. Choose a DNS hostname that resolves to the VPS and make ports 80 and 443 available for Caddy. Create a private service data directory writable by UID/GID `1000:1000`, and private Caddy data and config directories writable by `10001:10001`. `deploy/environment.example` lists the paths and hostname. Store only these deployment values in the Compose environment file.
2. From the repository root, use a protected host path for owner output and run the following commands. The backend image uses the Node version in `.node-version` and requires no npm runtime installation.

   ```sh
   umask 077
   docker compose --env-file /protected/cloudsync.env -f deploy/compose.yaml config --quiet
   docker compose --env-file /protected/cloudsync.env -f deploy/compose.yaml build cloudsync
   docker compose --env-file /protected/cloudsync.env -f deploy/compose.yaml run --rm --no-deps -T \
     cloudsync provision-owner /data > /protected/cloudsync-owner.json
   docker compose --env-file /protected/cloudsync.env -f deploy/compose.yaml up -d
   ```

3. Confirm the service is healthy with Compose and verify the HTTPS endpoint with a normal trusted certificate chain. An unauthenticated `GET /v1/vault/limits` returns `401`. Keep the owner credential and invitations outside the image, Compose configuration and shell history. Use the owner CLI commands (which read `ownerCredential` directly from the protected JSON file) to manage invitations and devices:

   ```sh
   node src/server/node/main.ts issue-invitation https://sync.example.com /protected/cloudsync-owner.json
   node src/server/node/main.ts list-devices https://sync.example.com /protected/cloudsync-owner.json
   node src/server/node/main.ts revoke-device https://sync.example.com /protected/cloudsync-owner.json <device-id>
   ```

   Provision the first device and save its independent recovery kit in protected storage before starting sync. See [Obsidian setup](OBSIDIAN.md).

   The Compose file sets `CLOUDSYNC_TRUST_PROXY=1` on the private `backend` network so enrollment rate limiting isolates callers by the IP forwarded by Caddy. Optional environment variables are `CLOUDSYNC_QUOTA_BYTES`, `CLOUDSYNC_REQUESTS_PER_MINUTE` (default `3000` for authenticated devices), and `CLOUDSYNC_ALLOWED_ORIGINS`.

The backend checks its metadata store and blob directory on `GET /readyz`. `/metrics` is accepted only from a loopback peer to the Node process. Run the same check from inside the backend container, for example with `docker compose exec cloudsync node -e "fetch('http://127.0.0.1:8080/metrics').then(r=>r.text()).then(console.log)"`. Add the same Compose file and environment flags used at installation. Metrics include HTTP response counts by status, vault revision, available filesystem bytes, backup age and observed checkpoint lag. Lag is an aggregate of checkpoints reported in change requests by active credentials, including the last observed point for offline devices. There is no plaintext path, credential, device identifier or request body in these metrics.

## Upgrade an existing instance

Review the candidate changelog, supported schema range and checksums. Build and smoke-test the replacement privately. Take a verified stopped-service backup, then start the new build as the only writer and verify service readiness, authenticated inventory and client sync. Keep the prior build and untouched archive until the upgrade is accepted. If reverting to an older revision, restore the checked archive into a new generation and use the client recovery procedure below. An older process should only open a schema it supports.

## Stopped backup

Stop the CloudSync container and keep its storage detached from any other serving process throughout backup. The CLI refuses a data directory held by an active CloudSync process. On the host, use the pinned Node runtime as the account with access to both the stopped data directory and a separate private backup parent. The archive destination must be a fresh directory path.

```sh
docker compose --env-file /protected/cloudsync.env -f deploy/compose.yaml stop cloudsync
node src/server/node/main.ts backup /srv/cloudsync/data /protected/backups/cloudsync-2026-11-28
node src/server/node/main.ts verify-backup /protected/backups/cloudsync-2026-11-28
docker compose --env-file /protected/cloudsync.env -f deploy/compose.yaml up -d
```

The archive includes checkpointed SQLite metadata, referenced ciphertext, and a manifest of SHA-256 hashes and sizes. Staged unreferenced bytes are excluded. Capture includes their immutable ID verifiers and resets their allocated bytes in the archive. Verification checks SQLite integrity, version links, live heads, and each ciphertext against the manifest and metadata. The command cannot verify plaintext or recreate the independently held recovery kit. Protect the entire archive, including its metadata, and retain it independently of the VPS. Keep known device revocations recorded off-volume so a restored snapshot can be brought up to date before exposure.

## Clean restore and generation recovery

1. Keep the original instance stopped, retain its data, and verify the intended archive. Restore into a new path on a clean instance. `restore-new-generation` verifies the archive, copies and verifies each required file, then exposes the restored metadata under a fresh generation.

   ```sh
   node src/server/node/main.ts verify-backup /protected/backups/cloudsync-2026-11-28
   node src/server/node/main.ts restore-new-generation /protected/backups/cloudsync-2026-11-28 /srv/cloudsync/recovered
   node src/server/node/main.ts verify-vault /srv/cloudsync/recovered
   ```

2. Before serving, reapply device revocations that happened after the backup using `node src/server/node/main.ts revoke-stored-device /srv/cloudsync/recovered <device-id>`. The new generation invalidates outstanding invitation and pagination tokens and clears old commit results. Known operation IDs remain reserved.
3. Point `CLOUDSYNC_DATA_DIR` at the new data path, confirm the backend user can write it, and run Compose with the deployment configuration. Enroll a fresh device with a new invitation and the separately kept recovery kit. Confirm expected files and valid retained versions.
4. On an existing unlocked client, open **CloudSync status** and select **Confirm recovery and reconcile**. The client holds its prior checkpoint until it resolves the replacement snapshot. Conflicting local edits remain available in conflict copies.

The backup and restore conformance suite exercises these operations on real SQLite and disk stores. Container startup, certificate issuance and public HTTPS acceptance must be verified on the intended deployment host.
