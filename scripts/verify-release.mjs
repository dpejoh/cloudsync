import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { packageRelease } from "./package-release.mjs";

const staging = await mkdtemp(join(tmpdir(), "cloudsync-reproducibility-"));
const first = join(staging, "first");
const second = join(staging, "second");

function extracted(archive, path, encoding = "utf8") {
  return execFileSync("tar", ["-xOzf", archive, path], { encoding });
}

try {
  const names = await packageRelease(first);
  assert.deepEqual(await packageRelease(second), names);
  for (const name of [...names, "SHA256SUMS"]) assert.deepEqual(await readFile(join(first, name)), await readFile(join(second, name)), name);
  execFileSync("sha256sum", ["--check", "SHA256SUMS"], { cwd: first, stdio: "inherit" });
  const [pluginName, serverName] = names;
  const plugin = join(first, pluginName);
  const server = join(first, serverName);
  const manifest = JSON.parse(extracted(plugin, "cloudsync/manifest.json"));
  assert.equal(manifest.id, "cloudsync");
  assert.match(extracted(plugin, "cloudsync/LICENSE.noble-hashes"), /MIT License/);
  assert.match(extracted(plugin, "cloudsync/LICENSE"), /Apache License/);
  assert.match(extracted(plugin, "cloudsync/main.js"), /require\("obsidian"\)/);
  assert.match(extracted(plugin, "cloudsync/styles.css"), /\.cs-diff-view/);
  const pluginBom = JSON.parse(extracted(plugin, "cloudsync/sbom.cdx.json"));
  assert.equal(pluginBom.metadata.component.version, manifest.version);
  assert.deepEqual(pluginBom.components.map(({ name }) => name), ["@noble/hashes"]);
  const serverBom = JSON.parse(extracted(server, "cloudsync-server/sbom.cdx.json"));
  const runtime = JSON.parse(extracted(server, "cloudsync-server/deploy/server-package.json"));
  assert.equal(runtime.version, manifest.version);
  assert.deepEqual(runtime, JSON.parse(extracted(server, "cloudsync-server/package.json")));
  assert.deepEqual(serverBom.components.map(({ name }) => name), ["node", "caddy"]);
  const serverFiles = execFileSync("tar", ["-tzf", server], { encoding: "utf8" }).trim().split("\n");
  assert.ok(serverFiles.every((path) => path.startsWith("cloudsync-server/") && !/(?:^|\/)(?:\.git|\.env|node_modules|vault\.sqlite)(?:\/|$)/.test(path)));
  execFileSync("tar", ["-xzf", server, "-C", staging]);
  const command = ["src/server/node/main.ts", "provision-owner", join(staging, "synthetic-data")];
  const output = execFileSync(process.execPath, command, { cwd: join(staging, "cloudsync-server"), encoding: "utf8" });
  assert.ok(JSON.parse(output).ownerCredential);
  console.log("Plugin and server tarballs are reproducible, licensed, and checksummed");
} finally {
  await rm(staging, { recursive: true, force: true });
}
