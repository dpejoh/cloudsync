import { copyFile, mkdir } from "node:fs/promises";
import { build } from "esbuild";

const output = "dist/plugin/cloudsync";
await mkdir(output, { recursive: true });
const allowedExternals = new Set(["obsidian", "@codemirror/state", "@codemirror/view"]);
const result = await build({
  entryPoints: ["src/plugin/main.ts"],
  outfile: `${output}/main.js`,
  bundle: true,
  external: [...allowedExternals],
  platform: "browser",
  format: "cjs",
  target: "es2022",
  legalComments: "none",
  minify: true,
  metafile: true,
});
const imports = Object.values(result.metafile.outputs).flatMap((entry) => entry.imports);
if (imports.some((entry) => !allowedExternals.has(entry.path) || !entry.external)) throw new Error("Plugin package contains an unsupported external import");
await Promise.all([
  copyFile("plugin/manifest.json", `${output}/manifest.json`),
  copyFile("plugin/styles.css", `${output}/styles.css`),
  copyFile("LICENSE", `${output}/LICENSE`),
  copyFile("node_modules/@noble/hashes/LICENSE", `${output}/LICENSE.noble-hashes`),
]);
