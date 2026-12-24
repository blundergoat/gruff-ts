/**
 * Validates Git binary patch framing, extended-header mode/move pairs, and Git header paths for stdin unified diffs.
 */

export const INVALID_PATCH_MESSAGE = "stdin did not contain a unified diff with complete file headers and hunks; pipe the output of git diff, or nothing when there is no change.";

const METADATA_PAIRS = [["old mode ", "new mode "], ["rename from ", "rename to "], ["copy from ", "copy to "]] as const;

// Reject Git's mnemonic prefixes so a label such as i/ for the index cannot be mistaken for a directory.
const MNEMONIC_PREFIX_PAIRS = new Set(["c:i", "i:w", "c:w", "o:w", "1:2"]);
// `git diff -R` swaps a/ and b/, or the letters that diff.mnemonicPrefix writes.
const REVERSED_PREFIXES = /^"?(?:b\/.* "?a|w\/.* "?[ico]|i\/.* "?c|2\/.* "?1)\//u;
const ONE_FILE_GIT_HEADER = /^diff --git ("?)(\w)\/(.+)\1 \1(\w)\/\3\1$/u;

// Git quotes non-ASCII bytes in octal and uses named escapes for control characters, quotation marks and literal backslashes.
const GIT_PATH_ESCAPES: Record<string, string> = { a: "\x07", b: "\b", t: "\t", n: "\n", v: "\v", f: "\f", r: "\r", '"': '"', "\\": "\\" };

/**
 * Reports whether `line` is a complete Git binary diff marker (`GIT binary patch` or `Binary files <src> and <dst> differ`).
 *
 * @param line - Non-hunk patch line inside a Git file section.
 * @returns True only for a complete binary marker line.
 */
export function isBinaryMarker(line: string): boolean {
  return line === "GIT binary patch" || (line.startsWith("Binary files ") && line.includes(" and ") && line.endsWith(" differ"));
}

/**
 * Reports whether `modeValue` is a valid six-digit octal Git file mode such as `100644`.
 *
 * @param modeValue - Substring following a Git mode header prefix.
 * @returns True when `modeValue` consists of six octal digits.
 */
export function isValidGitMode(modeValue: string): boolean {
  return /^[0-7]{6}$/u.test(modeValue);
}

/**
 * Reports whether `rel` is a safe project-relative patch path without parent traversal, NUL bytes, or absolute/drive prefixes.
 *
 * @param rel - Normalised path extracted from a unified diff header.
 * @returns True when `rel` stays beneath a candidate root; otherwise false.
 */
export function isSafeRelativePatchPath(rel: string): boolean {
  const trimmed = rel.replace(/\\/gu, "/").replace(/\/+$/u, "");
  if (!trimmed || trimmed === "." || trimmed.includes("\0") || trimmed.startsWith("/") || /^[A-Za-z]:/u.test(trimmed)) {
    return false;
  }
  return !trimmed.split("/").includes("..");
}

/**
 * Reads the paths from a `diff --git` line whose prefixes look reversed, such as `b/` before `a/`.
 * A real move between folders with those names also matches, so the caller must check the rename or copy lines.
 *
 * @param line - Full `diff --git ...` header line outside hunk bodies.
 * @returns Both paths as Git wrote them, or undefined when the prefixes are not reversed.
 */
export function reversedGitHeaderPaths(line: string): string | undefined {
  const paths = line.slice("diff --git ".length);
  const middle = Math.floor(paths.length / 2);
  // With --no-prefix an edit repeats one path, and a folder such as "b/my a/" can look like two prefixes.
  const isOnePath = paths.slice(0, middle) === paths.slice(middle + 1);
  return !isOnePath && REVERSED_PREFIXES.test(paths) ? paths : undefined;
}

/**
 * Checks whether a `diff --git` line uses a `diff.mnemonicPrefix` letter pair such as `i/` and `w/`.
 *
 * @param line - Full `diff --git ...` header line outside hunk bodies.
 * @returns True when the source and destination start with a recognised pair.
 */
export function isMnemonicPrefixGitHeader(line: string): boolean {
  const sameFile = ONE_FILE_GIT_HEADER.exec(line);
  if (sameFile?.[2] && sameFile[4]) {
    return MNEMONIC_PREFIX_PAIRS.has(`${sameFile[2]}:${sameFile[4]}`);
  }
  const rest = line.slice("diff --git ".length).trim();
  const first = readGitHeaderToken(rest, 0);
  const second = first ? readGitHeaderToken(rest, first.nextCursor) : undefined;
  if (!first || !second) {
    return false;
  }
  const oldToken = decodeGitPath(first.token);
  const newToken = decodeGitPath(second.token);
  if (oldToken.length < 3 || newToken.length < 3 || oldToken[1] !== "/" || newToken[1] !== "/") {
    return false;
  }
  return MNEMONIC_PREFIX_PAIRS.has(`${oldToken[0]}:${newToken[0]}`);
}

/**
 * Match both copies of an unchanged pathname because Git leaves spaces unquoted.
 *
 * @param line - Full Git file header, with or without the usual a/ and b/ prefixes.
 * @returns The decoded path, or undefined when the two names differ.
 */
export function sameGitHeaderPath(line: string): string | undefined {
  const target = /^diff --git ("?)a\/(.+)\1 (\1b\/\2\1)$/u.exec(line)?.[3];
  if (target) return diffPath(target);
  // With --no-prefix a leading a/ or b/ belongs to the actual filename.
  const literal = /^diff --git (.+) \1$/u.exec(line)?.[1];
  return literal ? decodeGitPath(literal) : undefined;
}

/**
 * Extracts normalized old and new paths from a `diff --git` header line.
 * Same-path matching runs first because Git leaves spaces unquoted in ordinary filenames, and an unquoted rename fallback splits on ` b/`
 * so path-safety checks still inspect destinations after spaces instead of truncating at the first whitespace boundary.
 *
 * @param line - Full `diff --git ...` header line.
 * @returns Object containing optional normalized `oldPath` and `newPath`.
 */
export function parseGitHeaderPaths(line: string): { oldPath?: string; newPath?: string } {
  const same = sameGitHeaderPath(line);
  if (same !== undefined) {
    return { oldPath: same, newPath: same };
  }
  const rest = line.slice("diff --git ".length).trim();
  const first = readGitHeaderToken(rest, 0);
  const second = first ? readGitHeaderToken(rest, first.nextCursor) : undefined;
  if (second && rest.slice(second.nextCursor).trim()) {
    const split = rest.lastIndexOf(" b/");
    if (split !== -1) {
      return optionalHeaderPathPair(diffPath(rest.slice(0, split)), diffPath(rest.slice(split + 1)));
    }
  }
  return optionalHeaderPathPair(first ? diffPath(first.token) : undefined, second ? diffPath(second.token) : undefined);
}

/**
 * Normalizes a unified-diff target-header path for finding lookup while preserving `/dev/null` as the deleted-target marker.
 *
 * @param rawPath - Raw path suffix extracted after the `+++ ` header prefix.
 * @returns Normalized forward-slash path relative to the diff root, or `/dev/null` for deleted targets.
 */
export function diffPath(rawPath: string): string {
  // Git separates an optional timestamp with a tab. Spaces before the tab belong to the filename.
  const path = rawPath.replace(/\t.*$/u, "");
  return decodeGitPath(path).replace(/^(?:a|b)\//u, "");
}

/**
 * Decode the pathname Git prints in patch headers or rename metadata so it matches the file discovered on disk.
 *
 * @param path - A pathname from the patch, optionally enclosed in double quotes.
 * @returns The decoded Git pathname, including any directory prefix supplied by the caller.
 */
export function decodeGitPath(path: string): string {
  // Git leaves ordinary names unquoted, including any spaces in the filename.
  if (!path.startsWith('"') || !path.endsWith('"')) return path;
  return path.slice(1, -1).replace(/(?:\\[0-7]{3})+|\\([abtnvfr"\\])/gu, (escaped: string, named: string | undefined) => {
    // Named escapes represent literal characters in the filename, such as a tab or quotation mark.
    if (named !== undefined) return GIT_PATH_ESCAPES[named] ?? named;
    // A UTF-8 character can span several octal-escaped bytes. Decode each run together.
    const octets = escaped.split("\\").slice(1).map(digits => Number.parseInt(digits, 8));
    return Buffer.from(octets).toString("utf8");
  });
}

/**
 * Packs non-empty, non-`/dev/null` source and destination paths into an optional header pair object.
 *
 * @param oldPath - Normalized source path, or undefined when missing.
 * @param newPath - Normalized destination path, or undefined when missing.
 * @returns Object containing `oldPath` and/or `newPath` when present and not `/dev/null`.
 */
function optionalHeaderPathPair(oldPath?: string, newPath?: string): { oldPath?: string; newPath?: string } {
  return {
    ...(oldPath && oldPath !== "/dev/null" ? { oldPath } : {}),
    ...(newPath && newPath !== "/dev/null" ? { newPath } : {}),
  };
}

/**
 * Reads one C-quoted or whitespace-delimited path token starting at or after `startCursor`.
 *
 * @param text - Tail of a `diff --git` line.
 * @param startCursor - Character offset to begin scanning.
 * @returns Extracted raw token and next offset, or undefined when no token remains.
 */
function readGitHeaderToken(text: string, startCursor: number): { token: string; nextCursor: number } | undefined {
  let cursor = startCursor;
  while (cursor < text.length && text[cursor] === " ") cursor += 1;
  if (cursor >= text.length) return undefined;
  if (text[cursor] !== '"') {
    const space = text.indexOf(" ", cursor);
    const end = space === -1 ? text.length : space;
    return { token: text.slice(cursor, end), nextCursor: end };
  }
  const start = cursor;
  cursor += 1;
  while (cursor < text.length) {
    if (text[cursor] === "\\") {
      cursor += 2;
      continue;
    }
    if (text[cursor] === '"') {
      return { token: text.slice(start, cursor + 1), nextCursor: cursor + 1 };
    }
    cursor += 1;
  }
  return { token: text.slice(start), nextCursor: text.length };
}

/**
 * Validates one extended-header mode/move line in a Git diff section, returning the next required prefix or `null` on invalid metadata.
 *
 * @param line - Current header outside a hunk.
 * @param expected - Required second header from the preceding line.
 * @returns The next required prefix, `undefined` when no follow-up is required, or `null` when the header violates Git's pair contract.
 */
export function stepMetadataHeader(line: string, expected: string | undefined): string | undefined | null {
  if (expected) {
    if (!line.startsWith(expected) || line.length === expected.length) return null;
    if (expected === "new mode " && !isValidGitMode(line.slice(expected.length))) return null;
    return undefined;
  }
  for (const [first, second] of METADATA_PAIRS) {
    if (line.startsWith(second) || line === first) return null;
    if (line.startsWith(first)) {
      if (first === "old mode " && !isValidGitMode(line.slice(first.length))) return null;
      return second;
    }
  }
  return undefined;
}

/**
 * Reports whether an encoded row in a Git binary patch has the exact length required by its leading byte-count marker.
 *
 * @param encodedRow - One base85-encoded line from a `GIT binary patch` block.
 * @returns True when the line matches Git's base85 grammar and exact length formula.
 */
function isValidBinaryRow(encodedRow: string): boolean {
  if (!/^[A-Za-z](?:[!-~]{5})+$/u.test(encodedRow)) return false;
  const code = encodedRow.charCodeAt(0);
  const bytes = code <= 90 ? code - 64 : code - 96 + 26;
  return encodedRow.length === 1 + Math.ceil(bytes / 4) * 5;
}

/**
 * Validates one Git binary block without applying it.
 *
 * @param lines - Patch records without their line terminators.
 * @param start - Header index of a forward or reverse binary block.
 * @returns Index of the blank line ending the block, or `undefined` when the block is malformed.
 */
function binaryBlockEnd(lines: string[], start: number): number | undefined {
  if (!/^(?:literal|delta) [0-9]+$/u.test(lines[start] ?? "")) return undefined;
  let end = start + 1;
  while (isValidBinaryRow(lines[end] ?? "")) end++;
  if (end === start + 1 || lines[end] !== "") return undefined;
  return end;
}

/**
 * Consumes the forward block and optional reverse block after a `GIT binary patch` line, rejecting any third block.
 *
 * @param lines - Patch records without their line terminators.
 * @param start - Index immediately after `GIT binary patch`.
 * @returns Index of the blank line terminating the final binary block, or `undefined` when malformed or extra blocks appear.
 */
export function consumeBinaryBlocks(lines: string[], start: number): number | undefined {
  let end = binaryBlockEnd(lines, start);
  if (end === undefined) return undefined;
  if (/^(?:literal|delta) /u.test(lines[end + 1] ?? "")) {
    end = binaryBlockEnd(lines, end + 1);
    if (end === undefined || /^(?:literal|delta) /u.test(lines[end + 1] ?? "")) return undefined;
  }
  return end;
}
