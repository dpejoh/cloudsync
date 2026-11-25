# Node reference service

The reference service uses the pinned Node runtime in `.node-version` and a single serving process. An owner provisions a fresh data directory with a local administrative command, then supplies the owner credential as a bearer credential to issue device invitations. The provision command emits that credential once on standard output. Save the output in protected storage outside the server data volume. SQLite stores the owner's verifier and each device's verifier.

```sh
umask 077
node src/server/node/main.ts provision-owner /path/to/data > /protected/owner-credential.json
node src/server/node/main.ts serve /path/to/data
```

The listener defaults to `127.0.0.1:8080`. Set `CLOUDSYNC_HOST` and `CLOUDSYNC_PORT` to override the listener. Terminate HTTPS at an independently configured reverse proxy and keep the listener private. `GET /readyz` returns `204` when the provisioned metadata store and disk directory are accessible. Incoming requests have a 10-second header deadline and 30-second request deadline. The service uses the socket peer address for redemption throttling. A reverse proxy sharing one peer address shares the same redemption bucket. Defaults are 30 redemption attempts per minute per peer and 600 authenticated requests per minute per credential.

Browser requests use a fixed CORS allowlist for the Obsidian desktop and local mobile origins. `CLOUDSYNC_ALLOWED_ORIGINS` accepts a comma-separated override. Keep the allowlist exact and pass preflight and authorization headers through the HTTPS proxy. The service upgrades schema v2 on open. Schema v1 development directories with existing data require keeping the prior development build and exporting the owner data before starting fresh.

The default 10 GiB ciphertext quota includes staging, committed and reclaiming bytes. `CLOUDSYNC_QUOTA_BYTES` overrides that default. Blob installation reserves quota before writing, flushes the immutable object before the ready marker, and accepts a retry with identical bytes. After reclamation, the service retains the digest and allows the same bytes to be staged again. Garbage collection runs at startup and hourly. Expired unreferenced bytes free quota after the disk removal is flushed. Feed records and superseded versions age from commit time. Live heads and pinned snapshot references keep their ciphertext available. Compact identifiers and digests remain after replay results and blob bytes expire so the service can reject reuse.

Run `npm run test:service` against the real Node HTTP, SQLite and disk layers. The [VPS runbook](VPS.md) covers the stopped backup and generation-recovery commands, Compose, and internal metrics.
