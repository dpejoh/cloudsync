# CloudSync

Fast, end-to-end encrypted file sync for Obsidian with support for both a self-hosted Node.js VPS (SQLite + local blob storage) and serverless Cloudflare Workers (Durable Objects + R2).

## Highlights

- **End-to-end encryption**: Client-side Web Crypto AES-256-GCM encryption with transparent `deflate-raw` compression and Argon2id key derivation (`@noble/hashes`).
- **Sync & conflict safety**: Atomic multi-file commits, 3-way Markdown auto-merge, side-by-side conflict resolver, retained version history with diffs, and deleted-file recovery.
- **Realtime collaboration**: Advisory WebSocket wakeups, peer-aware adaptive sync pacing (quiet solo mode vs live push burst), and end-to-end encrypted live cursor presence.
- **Auth & multi-user hosting**: Zero-knowledge Password + TOTP 2FA account login, emergency recovery code reset, QR device pairing, multi-vault support, and invite-only multi-user hosting with per-user quotas and anti-enumeration.
- **Obsidian native UI**: Minimal 220 KiB plugin bundle (`obsidian` + `@noble/hashes`) supporting desktop and mobile (`isDesktopOnly: false`).

## Development & verification

```sh
npm ci --ignore-scripts
npm run check
npm run build:plugin
npm run release:package
```

## Documentation

- [Product and protocol requirements](docs/REQUIREMENTS.md)
- [Acceptance tests and release gates](docs/ACCEPTANCE.md)
- [HTTP protocol and conformance fixtures](docs/PROTOCOL.md)
- [Node reference service](docs/NODE-SERVICE.md)
- [Client core and byte encodings](docs/CLIENT-CORE.md)
- [Obsidian plugin setup](docs/OBSIDIAN.md)
- [VPS installation and recovery](docs/VPS.md)
- [Cloudflare Worker, Durable Object, and R2 adapter](docs/CLOUDFLARE.md)
- [Release checks and gates](docs/RELEASE.md)
- [Security reporting](SECURITY.md)
