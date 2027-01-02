#!/usr/bin/env node
// Checkouts run the source even if a local package build has left dist behind.
import { existsSync } from "node:fs";
import { createRequire } from "node:module";
import { resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const source = new URL("../src/cli.ts", import.meta.url);
if (existsSync(source)) {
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
  process.argv[1] = fileURLToPath(source);
  await import(source.href);
} else {
  const { enablePrivateCompileCache, quickAnswer } = await import("../dist/quick-answers.mjs");
  const answer = quickAnswer(process.argv.slice(2));
  if (answer !== undefined) {
    process.stdout.write(answer);
  } else {
    enablePrivateCompileCache();
    const cli = new URL("../dist/cli.mjs", import.meta.url);
    process.argv[1] = fileURLToPath(cli);
    await import(cli.href);
  }
}
