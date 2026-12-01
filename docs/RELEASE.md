# Release checklist

The repository ships a reproducible release candidate pipeline. The CI workflow verifies code and packages without deployment, release creation, uploads or publication. The owner approves any transition and supplies the required verification evidence.

## Build and verification

Use Node and npm versions from `.node-version` and `package.json`. On Linux with GNU tar and coreutils, run:

```sh
npm ci --ignore-scripts
npm run check
npm run release:package
(cd dist/release && sha256sum --check SHA256SUMS)
```

The package command writes the Obsidian plugin and server source archives, with notices, release notes, and CycloneDX SBOMs. The server source SBOM records the pinned companion image references. The OCI SBOM separately inventories software inside the built server image. `npm run release:verify` independently packages twice, verifies identical bytes and digests, and checks that the extracted server provisions with the pinned runtime.

For the local OCI check, select a Docker Buildx `docker-container` builder with the pinned BuildKit image, then run the verification. The script exports twice, compares normalized OCI archives, scans the result with pinned Syft, and records the local artifact checksums.

```sh
docker buildx create --name cloudsync-release --driver docker-container \
  --driver-opt image=moby/buildkit:v0.25.2@sha256:0f63d66f8d2de0bd16438284831a3e9ee6ca7cd57b6eb3ed6e38a7a456590fa7 \
  --use
npm run release:verify-image
(cd dist/release-image && sha256sum --check SHA256SUMS)
```

## Recorded internal evidence

- [x] Locked lint, strict type checking, 60 unit and conformance checks (25 unit + 35 conformance), and byte-for-byte tarball reproduction ran cleanly. Archive hashes and the packaged server's provisioning command verified.
- [x] Versioned protocol, reference service, encrypted reconciliation, stat-cached scanning, split IndexedDB blob storage, and stopped restore conformance run on Node. Synthetic crash, conflict, corruption and retry cases have executable coverage.
- [x] Cloudflare Worker + SQLite Durable Object + R2 adapter (`cloudflare/`) passed typecheck, Wrangler dry-run bundling (12.76 KiB gzipped), and all 9 shared service conformance tests on local `workerd` with persisted Durable Object SQLite and R2 storage.
- [x] Installed desktop Obsidian 1.15.1 two-vault E2E under Xvfb against the live Docker Compose + Caddy HTTPS stack verified enrollment, bidirectional Markdown sync, `.canvas` and binary `.png` creation and in-place updates (0 conflicts, 0 held files), rename without ghost files, delete into local `.trash`, edit/edit conflict preservation and issue dismissal, retained version history and restore, and lock/unlock persistence.
- [x] Docker Engine 29.10.1 and Compose 5.8.1 built the pinned `deploy/Dockerfile` image, provisioned an owner, verified Caddy HTTPS routing and `/metrics` edge isolation, tested the owner CLI over HTTPS, benchmarked 200-note batch upload (1,358 ms, exact 200 reads), idle fast-scan (9 ms, 0 reads), single dirty edit (14 ms, 1 read), and a 32 MiB binary round-trip, and verified stopped backup, fresh-generation restore, confirmed client recovery with preserved offline edits, and device revocation.
- [x] Pinned BuildKit produced matching normalized OCI archives in two independent builds. The offline, read-only scanner generated a CycloneDX image SBOM and the image bundle checksums verified.

- [x] Installed Obsidian 1.15.1 on an isolated Android 14 x86_64 emulator using the official APK (WebView 113.0.5672.136). The packaged plugin enrolled with a recovery kit over lab-trusted HTTPS, synchronized Markdown both ways, forced a fresh unlock after the app was stopped, and retained checkpoint 2. The peer decrypted a 32 MiB Android upload and matched its SHA-256. Android WebView rejected a separate untrusted test certificate. Enrollment took about 2.6 seconds and restart unlock about 1.3 seconds in this emulator. Physical-device performance, native lifecycle and the intended HTTPS hostname remain open. [Official Obsidian download](https://obsidian.md/download)

## Gates before release

- [ ] Document dependency review, third-party notices for the actual shipped plugin and images, and approved identity and scope.
- [ ] Run installed plugin acceptance on iOS and Android, including foreground scheduling, oldest-device KDF measurements, storage and current filesystem behavior. Resolve server and host limitations or explicitly approve a narrowed supported scope.
- [ ] Pass clean deployment against the intended trusted DNS and public certificate chain. Rerun the sample backup, restore and client-recovery procedure there.
- [ ] Complete independent security review and resolve release blockers. Approve the security reporting channel and supported-version statement.
- [ ] Review the final exact packaged outputs and SBOMs, capture checksum and container evidence, and obtain explicit private beta approval.

## Installed mobile acceptance

Use the exact checksummed candidate, two synthetic vaults and a disposable service reached through the intended HTTPS hostname. Use a desktop vault as the peer. Run the checklist on physical iOS and Android devices, including the oldest proposed device and OS combination for each. Emulator runs can catch runtime and integration failures before that check. Record the device model, OS and Obsidian versions, package checksum, service revision, and test outcomes. Use synthetic note content and keep credentials and recovery material out of the evidence.

| Check | Procedure and evidence |
| --- | --- |
| Enrollment, unlock, and recovery | Install the plugin in the synthetic vault, enroll with a fresh invitation and a separately supplied kit, and sync a note from the desktop. Force-close Obsidian, reopen it, unlock, and verify the expected note and retained versions. Record elapsed unlock time and peak app memory on the oldest devices. |
| Text and conflicts | Edit the same note on both devices while offline, then reconnect them in sequence. Verify that both edits survive and record the visible conflict status. Restart the phone app and repeat sync to check that it keeps one conflict copy. |
| Attachments and limited host operations | Transfer a synthetic binary attachment in both directions and compare its SHA-256 hash. Repeat at the 32 MiB limit. Verify that an oversized attachment stays local with a visible skip. Update an attachment on the peer and verify that the phone preserves its existing bytes and places the incoming version in a conflict copy where replacement is unsupported. |
| Delete and restore | Delete a synced synthetic note on one device. Verify retained history and the peer's manual-removal status where conditional deletion is unsupported. Restore from history, then verify the restored bytes on both sides. |
| Suspension and transport | Background the app, disable connectivity, then reopen and reconnect. Verify that pending work resumes. Repeat while interrupting a transfer. Confirm that an expired or untrusted test certificate is rejected and authenticated sync resumes only through the trusted test endpoint. |
| Backup recovery on the intended host | Take the documented stopped backup, restore onto a fresh data directory and generation, and enroll a fresh vault with the separate recovery kit. Verify note hashes and expected versions. Exercise an existing device with an offline edit and verify the edit survives the confirmed rebase. |

Mark the mobile and intended-host gates complete only when the evidence covers those environments and any release-blocking failures are resolved. Record the minimum supported Obsidian and OS versions after testing.

## Independent review handoff

Provide the reviewer with the exact commit, package checksums, OCI inventory, [threat model](THREAT-MODEL.md), [wire contract](PROTOCOL.md), [client encoding and recovery design](CLIENT-CORE.md), and [operator runbook](VPS.md). Use the synthetic service setup for dynamic review and use a private reporting channel.

Ask the reviewer to trace key derivation and nonce separation, enrollment and device revocation, authenticated paths and tombstones, local checkpoint and conflict handling, metadata and blob atomicity, and restore into a new generation. Have them check what a compromised relay or backup can learn or cause, and compare the results with the public claims. Record the reviewed commit, scope, findings, remediations and retest outcomes before approving a beta.

## Subsequent gates

- [ ] Repeat release checks after beta and obtain separate approval before any VPS 1.0.0 publication. Ensure supported install and upgrade paths, notices, changelog, security contact, reproducible artifact evidence and operational runbooks match the final revision.
- [ ] Start Cloudflare support only after the approved VPS gate. Require deployed conformance, capacity, schema upgrade, retention and restore evidence.
- [ ] Confirm eligibility, identity, name and current Obsidian directory rules before separate submission approval. The official registry already includes `cloud-sync` with display name `Cloud sync`. Record the owner's name-clearance or rename decision before submitting this similarly named candidate. [Official Obsidian plugin registry](https://github.com/obsidianmd/obsidian-releases/blob/master/community-plugins.json)
