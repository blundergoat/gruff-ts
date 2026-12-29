#!/usr/bin/env node
// Starts the packaged TypeScript CLI with a loader resolved from the install.

import { createRequire } from "node:module";
import { resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const require = createRequire(import.meta.url);
let loaderPath;
try {
  loaderPath = require.resolve("tsx");
} catch (error) {
  if (error.code !== "MODULE_NOT_FOUND") {
    throw error;
  }
  // The old bare --import tsx fallback searched from the caller's working directory.
  loaderPath = createRequire(resolve("package.json")).resolve("tsx");
}

// Without this, tsx reads the tsconfig.json of the scanned project, and its `paths` could make gruff-ts load files from there.
process.env.TSX_TSCONFIG_PATH = fileURLToPath(new URL("../tsconfig.json", import.meta.url));
await import(pathToFileURL(loaderPath).href);
const cli = new URL("../src/cli.ts", import.meta.url);
// The CLI uses argv[1] to distinguish direct execution from a library import.
process.argv[1] = fileURLToPath(cli);
await import(cli.href);
