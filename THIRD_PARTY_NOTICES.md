# Third-party notices

CloudSync's source is licensed under Apache-2.0. The Obsidian plugin bundles `@noble/hashes` 2.4.0 for Argon2id and SHA-256. Its MIT text is included as `LICENSE.noble-hashes` in the plugin folder. Obsidian supplies its own host API at runtime. Type definitions, the bundler and test libraries remain in the development checkout. [@noble/hashes license](https://github.com/paulmillr/noble-hashes/blob/2.4.0/LICENSE)

The CloudSync server package uses Node.js built-ins and includes no npm runtime packages. The deployment references pinned Docker Official Images for Node.js and Caddy. The server OCI image retains the Node image's upstream files and notices. The application and OCI SBOMs record different layers of the inventory. Review applicable upstream and operating-system licenses before distributing images. [Node.js image sources](https://github.com/nodejs/docker-node), [Caddy image sources](https://github.com/caddyserver/caddy-docker)
