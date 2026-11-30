# Cloudflare deployment (Worker, SQLite Durable Object, and R2)

The `cloudflare/` package runs the same `ProtocolService`, `VaultStore`, and `BlobStore` contracts as the VPS server on Cloudflare Workers, a SQLite-backed Durable Object (`CloudSyncVault`), and a private R2 bucket (`BLOBS`).

## Local verification

From `cloudflare/`, install the locked dependencies, typecheck, dry-run bundle, and run the shared service conformance suite against local `workerd` with persisted SQLite Durable Objects and R2:

```sh
cd cloudflare
npm ci
npm run typecheck
npm run dry-run
cd ..
CLOUDSYNC_SERVICE_FIXTURE=cloudflare/test-fixture.ts npm run test:service
```

## Deployment setup

1. Create a private R2 bucket matching `bucket_name` in `cloudflare/wrangler.jsonc` (default: `cloudsync-blobs`):

   ```sh
   npx wrangler r2 bucket create cloudsync-blobs
   ```

2. Generate a random 32-byte unpadded base64url owner credential and its SHA-256 base64url verifier locally. Save the owner credential in a protected local JSON file (never commit it or place it in `wrangler.jsonc`), and upload only the verifier as a Wrangler secret:

   ```sh
   node -e '
     import("node:crypto").then(async ({ randomBytes, createHash }) => {
       const ownerCredential = randomBytes(32).toString("base64url");
       const verifier = createHash("sha256").update(ownerCredential).digest("base64url");
       console.log(JSON.stringify({ ownerCredential, verifier }, null, 2));
     });
   '
   npx wrangler secret put OWNER_CREDENTIAL_VERIFIER
   ```

3. Deploy the Worker from `cloudflare/`:

   ```sh
   npx wrangler deploy
   ```

4. Optional configuration vars in `wrangler.jsonc` or the Cloudflare dashboard:
   - `CLOUDSYNC_QUOTA_BYTES`: maximum stored ciphertext bytes (defaults to 9 GiB to leave headroom inside the 10 GiB free R2 tier).
   - `CLOUDSYNC_REQUESTS_PER_MINUTE`: per-device authenticated request ceiling (default `3000`).
   - `CLOUDSYNC_ALLOWED_ORIGINS`: comma-separated CORS allowlist (defaults to Obsidian desktop and mobile origins).

## Operational notes

- Garbage collection runs automatically via Durable Object alarms (`alarm()`), scheduled hourly after staging or commit traffic.
- All endpoints enforce the same strict Obsidian CORS allowlist, HTTPS transport, device key confirmation, and per-IP enrollment throttling using `CF-Connecting-IP`.
- Cloudflare backup and restore procedures are separate from the VPS stopped-service backup CLI. Verify live Cloudflare deployment conformance, quota headroom, and backup/restore before using Cloudflare for production data.
