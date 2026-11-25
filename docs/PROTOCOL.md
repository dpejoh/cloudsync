# CloudSync HTTP protocol draft

The JSON types, limits, endpoints and error codes live in `src/protocol/v1.ts`. The shared request and response validators live in `src/protocol/validation.ts`. Use HTTPS with `Authorization: Bearer <credential>` for authenticated requests. Identifiers are lowercase random UUIDv4 values. Tags, invitation tokens and device credentials encode 32 bytes as unpadded base64url. Invitation creation has an empty request body. Redemption accepts a JSON object containing the invitation only.

| Method and route | Success | Required authority |
| --- | --- | --- |
| `POST /v1/enrollment/invitations` | `201` with invitation and expiry | Owner |
| `POST /v1/enrollment/redeem` | `200` with new device credential and vault identity | Valid invitation |
| `POST /v1/vault/confirm-key` | `204` with an idempotent vault-key confirmation | Device |
| `GET /v1/vault/limits` | `200` with effective quota, transfer, pagination and retention limits | Device |
| `PUT /v1/vault/blobs/{blobId}` | `204` for a staged chunk or exact byte retry | Device |
| `GET /v1/vault/blobs/{blobId}` | `200` with immutable `application/octet-stream` ciphertext | Device in the vault |
| `POST /v1/vault/commits` | `200` with the stored commit result, including on replay | Device |
| `GET /v1/vault/changes` | `200` with ordered change page and fixed upper revision | Device |
| `GET /v1/vault/snapshot` | `200` with a pinned page under a stable snapshot identity and revision | Device |
| `GET /v1/vault/files/{fileId}/versions` | `200` with a retained version page | Device |
| `GET /v1/devices` | `200` with device IDs and enrollment or revocation timestamps | Owner |
| `DELETE /v1/devices/{deviceId}` | `204` after the device is revoked | Owner |

Commit IDs are unique within the vault. Canonicalize a parsed request with `canonicalCommit`, UTF-8 encode it, and calculate its SHA-256 digest for replay comparison. Ordered blob references identify the ciphertext bytes authenticated by the encrypted descriptor. The initial revision and namespace revision are zero. A create supplies a null expected file revision. Rename and delete require the expected namespace revision. A restore that reserves a path requires the expected namespace revision and the retained source revision. An update must retain its existing path tag. A delete carries a null resulting tag, no content references, and an authenticated descriptor.

An enrolled device confirms its vault key using `{ proof, initialize }` before uploading or committing. The first authorized device may claim an empty vault with `initialize: true`. One transaction records the proof verifier and authorizes that device to write. Later devices submit the same proof with `initialize: false` after opening their independently delivered recovery kit. A retry with the same proof succeeds. A different proof returns `key_conflict` and cannot alter the vault. The proof uses a distinct client derivation domain and conveys no vault key material to the service.

Chunk size counts the 16-byte GCM tag. A full chunk carries 1,048,560 plaintext bytes. The hard limit is 33 chunk references for a 32 MiB file. Per-deployment limits may be lower. An empty version has no chunks, with the descriptor providing authentication. The draft byte encodings and vectors are in [Client core](CLIENT-CORE.md).

An initial changes request can include `afterRevision` and `limit`. A cursor identifies the pinned traversal and its original starting point and upper bound. A `410` from changes includes a `snapshotCursor` to the newly pinned snapshot. Snapshot pages contain current file heads, including authenticated tombstones. Follow the snapshot's cursors until complete, then resume changes after the snapshot revision. A lower same-generation revision is a rollback signal for a client that has already acknowledged a higher revision. The application must validate responses and enforce continuity beyond individual page boundaries. Malformed pages and unavailable dependencies require explicit failure handling.

The feed and retained-version intervals default to 30 days. The staged lease and snapshot lifetime default to 24 hours. The operation replay window defaults to 30 days, and a client operation timestamp may be at most five minutes ahead. A known operation is compared to its stored request digest before stale or base checks while its retry record is retained. Unknown operations outside the replay window are rejected. A `429` includes a positive `retryAfterSeconds` and a matching `Retry-After` header.

## Running tests

Use the Node version in `.node-version`. Install the locked dependencies with `npm ci`, then run `npm run typecheck` and `npm test` for wire validation and fixture tests.

`npm run test:service` defaults to the reference service over loopback HTTP with on-disk SQLite and ciphertext. `npm run test:client` uses that service, the real reconciler and a durable on-disk test journal. Override the fixtures for each additional shipping adapter. Fixture module paths can be absolute or relative to the repository root. Each fixture must use synthetic data and preserve the target's real persistence and transaction behavior across restarts.

| Environment variable | Export | Command |
| --- | --- | --- |
| `CLOUDSYNC_SERVICE_FIXTURE` | `openService` as defined in `tests/fixtures/service.ts` | `npm run test:service` |
| `CLOUDSYNC_CLIENT_FIXTURE` | `openClients` as defined in `tests/fixtures/client.ts` | `npm run test:client` |
| `CLOUDSYNC_OPERATOR_FIXTURE` | `openOperator` as defined in `tests/fixtures/operator.ts` | `npm run test:operator` |

`npm run test:conformance` runs all three suites. The default operator fixture backs up and restores the real SQLite and disk stores, then exercises the reconciler on the restored generation. Real-device, deployed Cloudflare, security review, and installation checks have separate release gates in the acceptance criteria.
