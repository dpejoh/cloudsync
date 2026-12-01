import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cp, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { gzipSync } from "node:zlib";
import { URL, fileURLToPath, pathToFileURL } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const releaseDocs = ["VPS", "NODE-SERVICE", "PROTOCOL", "CLIENT-CORE", "OBSIDIAN", "THREAT-MODEL", "RELEASE"].map((name) => `docs/${name}.md`);

function launch(command, args) {
  const result = spawnSync(command, args, { cwd: root, maxBuffer: 16 * 1024 * 1024 });
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error(`${command} failed: ${result.stderr.toString().trim()}`);
  return result.stdout;
}

async function json(file) {
  return JSON.parse(await readFile(join(root, file), "utf8"));
}

function license(id) {
  return [{ license: { id } }];
}

function bom(name, version, components, properties = [], completeness = "complete") {
  const reference = `${name}@${version}`;
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    version: 1,
    metadata: { component: { type: "application", "bom-ref": reference, name, version, licenses: license("Apache-2.0"), properties } },
    components,
    dependencies: [{ ref: reference, dependsOn: components.map((component) => component["bom-ref"]) }],
    compositions: [{ aggregate: completeness, assemblies: [reference] }],
  };
}

function pinnedImage(declaration, name) {
  const matches = new RegExp(`${name}:([^@\\s]+)@(sha256:[a-f0-9]{64})`).exec(declaration);
  if (!matches) throw new Error(`Missing pinned ${name} image reference`);
  const [, tag, digest] = matches;
  return { type: "container", name, version: tag, "bom-ref": `${name}@${digest}`, hashes: [{ alg: "SHA-256", content: digest.slice(7) }],
    scope: "required", properties: [{ name: "cloudsync:packaging", value: "external-oci-index" }] };
}

async function copyPaths(input, output, files) {
  await Promise.all(files.map((file) => cp(join(input, file), join(output, file), { recursive: true, errorOnExist: true, force: false })));
}

async function sourceFiles(directory) {
  const files = [];
  for (const entry of await readdir(join(root, directory), { withFileTypes: true })) {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) files.push(...await sourceFiles(path));
    else if (entry.isFile() && entry.name.endsWith(".ts")) files.push(path);
    else throw new Error(`Unexpected file in server package source: ${path}`);
  }
  return files;
}

async function writeJson(target, value) {
  await writeFile(target, `${JSON.stringify(value, null, 2)}\n`);
}

function tar(directory, component) {
  const bytes = launch("tar", ["-C", directory, "--format=ustar", "--sort=name", "--mtime=@0", "--owner=0", "--group=0",
    "--numeric-owner", "--mode=u=rwX,go=rX", "--create", "--file=-", component]);
  return gzipSync(bytes, { level: 9 });
}

export async function packageRelease(output = join(root, "dist/release")) {
  const manifest = await json("plugin/manifest.json");
  const runtime = await json("deploy/server-package.json");
  const lock = await json("package-lock.json");
  const noble = lock.packages["node_modules/@noble/hashes"];
  if (!noble || noble.license !== "MIT" || !noble.integrity?.startsWith("sha512-") ||
      Object.keys(lock.packages[""].dependencies).join() !== "@noble/hashes" ||
      Object.keys(noble.dependencies ?? {}).length) throw new Error("Review runtime package changes before packaging release notices and SBOM");
  if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(manifest.version)) throw new Error("Invalid release version");
  const nodeVersion = (await readFile(join(root, ".node-version"), "utf8")).trim();
  if (runtime.name !== "cloudsync-server" || runtime.version !== manifest.version || runtime.engines?.node !== nodeVersion ||
      runtime.private !== true || runtime.type !== "module" || runtime.license !== "Apache-2.0" ||
      !Object.keys(runtime).every((key) => ["name", "version", "private", "type", "license", "engines"].includes(key))) {
    throw new Error("The server runtime manifest must match the release and runtime pins");
  }
  launch(process.execPath, ["scripts/build-plugin.mjs"]);
  await mkdir(output, { recursive: true });
  const staging = await mkdtemp(join(output, ".staging-"));
  try {
    const plugin = join(staging, "cloudsync");
    const server = join(staging, "cloudsync-server");
    await Promise.all([mkdir(plugin), mkdir(server)]);
    await copyPaths(join(root, "dist/plugin/cloudsync"), plugin, ["LICENSE", "LICENSE.noble-hashes", "main.js", "manifest.json", "styles.css"]);
    await copyPaths(root, plugin, ["THIRD_PARTY_NOTICES.md", "CHANGELOG.md", "SECURITY.md", ...releaseDocs]);
    await copyPaths(root, server, [".dockerignore", ".node-version", "LICENSE", "THIRD_PARTY_NOTICES.md", "CHANGELOG.md", "SECURITY.md",
      ...["Caddyfile", "compose.yaml", "Dockerfile", "environment.example", "server-package.json"].map((name) => `deploy/${name}`),
      ...await sourceFiles("src/protocol"), ...await sourceFiles("src/server"), ...releaseDocs]);
    const version = manifest.version;
    await writeJson(join(server, "package.json"), runtime);
    const libraryRef = `pkg:npm/%40noble/hashes@${noble.version}`;
    await writeJson(join(plugin, "sbom.cdx.json"), bom("cloudsync-obsidian", version, [{ type: "library", name: "@noble/hashes", version: noble.version,
      "bom-ref": libraryRef, purl: libraryRef, licenses: license(noble.license), hashes: [{ alg: "SHA-512", content: Buffer.from(noble.integrity.slice(7), "base64").toString("hex") }] }],
    [{ name: "cloudsync:obsidian:min-version", value: manifest.minAppVersion }]));
    const images = [pinnedImage(await readFile(join(root, "deploy/Dockerfile"), "utf8"), "node"),
      pinnedImage(await readFile(join(root, "deploy/compose.yaml"), "utf8"), "caddy")];
    await writeJson(join(server, "sbom.cdx.json"), bom("cloudsync-server", version, images,
      [{ name: "cloudsync:node:version", value: nodeVersion }, { name: "cloudsync:packaging", value: "server-source-and-deployment" }], "incomplete_third_party_only"));
    const archives = [
      [`cloudsync-obsidian-${version}.tar.gz`, tar(staging, "cloudsync")],
      [`cloudsync-server-${version}.tar.gz`, tar(staging, "cloudsync-server")],
    ];
    let checksums = "";
    for (const [file, bytes] of archives) {
      await writeFile(join(output, file), bytes);
      checksums += `${createHash("sha256").update(bytes).digest("hex")}  ${file}\n`;
    }
    await writeFile(join(output, "SHA256SUMS"), checksums);
    return archives.map(([name]) => name);
  } finally {
    await rm(staging, { recursive: true, force: true });
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const output = process.argv[2] === undefined ? undefined : resolve(process.argv[2]);
  if (process.argv.length > 3) throw new Error("Usage: package-release.mjs [output-directory]");
  console.log((await packageRelease(output)).join("\n"));
}
