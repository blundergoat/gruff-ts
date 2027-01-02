// Build the installed CLI and worker together so both use the same analyser code.
import { rmSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const root = new URL("../", import.meta.url);
const output = new URL("dist/", root);
// A renamed shared chunk must not leave its previous version in the tarball.
rmSync(output, { recursive: true, force: true });
await build({
  absWorkingDir: fileURLToPath(root),
  entryPoints: ["src/cli.ts", "src/quick-answers.ts", "src/file-scan-worker-entry.ts"],
  outdir: "dist",
  outExtension: { ".js": ".mjs" },
  bundle: true,
  splitting: true,
  format: "esm",
  platform: "node",
  target: "node22.12",
  packages: "external",
});

// WORKER_ENTRY resolves this filename beside the compiled analyser chunk.
writeFileSync(new URL("file-scan-worker-bootstrap.mjs", output), [
  'import { enablePrivateCompileCache } from "./quick-answers.mjs";',
  'enablePrivateCompileCache();',
  'await import("./file-scan-worker-entry.mjs");',
  "",
].join("\n"));
