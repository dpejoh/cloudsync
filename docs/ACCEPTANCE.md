# Acceptance tests and release gates

## Test order

Commit executable contract and data-safety tests before introducing the sync engine. Use a deterministic fake clock, synthetic vaults, and a controlled transport that can drop, delay, or replay responses. Run the contract suite against the reference service first and reuse it against the real VPS and Cloudflare adapters. Record adapter and platform exceptions as release blockers until they are fixed or the supported product scope is narrowed.

| Group | Cases | Pass condition |
| --- | --- | --- |
| Revision and idempotency | Concurrent writers from the same base, exact duplicate requests, operation ID reused with a different payload, lost commit response, restart and replay | The committed file state, version and feed update are atomic. Replaying a committed operation never creates another version. A stale or rejected operation cannot change the main copy. |
| Conflicts | Edit/edit, edit/delete, rename/edit, delete/recreate, restore/edit, concurrent destination claims, existing conflict filename | Preserve both valuable versions. The active file is chosen through the conflict policy. A retry cannot clobber the reserved path or multiply conflict copies. |
| Local observation and application | Same mtime with different bytes, events lost during local apply, changes to a file immediately before apply, interrupted write, incomplete local/remote enumeration | Edits based on different bytes are recognized. Unknown listings do not cause a delete. Interrupted application retains usable bytes and a durable journal entry. |
| Names and binaries | NFC/NFD equivalents, case-only rename, case-folded duplicate paths, a file at another file's parent path, large binaries, empty files, attachment limit | Names are portable or clearly flagged for resolution. Unsupported files are reported and kept locally. Supported payloads round-trip byte for byte. |
| Feed and recovery | Pause mid-page, reinstall from a pinned snapshot, change the vault during snapshot pagination, resume past retained history, retry after re-establishing a cursor | The snapshot is internally consistent. A checkpoint represents a contiguous prefix of changes durably applied or preserved as conflicts. |
| Crash and garbage collection | Stop after upload but before commit, after commit but before response, after local staging but before apply, after apply but before checkpoint, and while reclaiming staged blobs | No committed metadata references missing data. Replayed work converges. Garbage collection can only remove objects with no live, history, snapshot, or active staging references. |
| Authentication and encryption | Enrollment expiry and reuse, credential revocation, malformed or cross-vault references, corrupt or reordered chunks, altered paths, forged deletes, known checkpoint rollback | Invalid requests are rejected before mutating state. Unauthenticated content cannot reach the local vault. Client-side encryption vectors agree on all supported runtimes. |
| Operator restore | Back up the VPS, restore on a clean machine, verify references and ciphertext, enroll with the independent recovery kit, reconcile a device that has edits from after the backup | The retained versions and file inventory match the backup. Rebase preserves newer local work. The recovery process is documented and repeatable. |

## Release gates

1. **VPS beta.** Rights and dependency review complete. Contract, crash, data-safety, crypto and restore suites pass. Installed plugin tested on desktop, iOS, and Android. A clean install passes over HTTPS with secrets held outside the image. Independent security review is complete and release-blocking findings are resolved.
2. **VPS 1.0.0.** Repeat release checks after beta. Ship pinned build tools, locked installs, lint, typecheck, integration tests, reproducible package and container builds, SBOM, notices, changelog, threat model, security contact, installation and upgrade docs. Operational logs are redacted and usable for diagnosing failed sync.
3. **Cloudflare support.** Run the same contract tests against deployed bindings. Measure throttling, CPU, memory and storage behavior at defined capacity. Verify fresh deploy, schema upgrade, retention, and restore of both transactional metadata and referenced ciphertext.
4. **Directory submission.** Confirm scope, identity, name, eligibility and current submission requirements. Submit after clearance. GitHub availability follows the VPS release gate independently of the directory review schedule.
