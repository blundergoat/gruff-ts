// Default-on behaviour of `security.path-traversal-candidate` and `security.unsafe-deserialization`, and positive and
// quiet controls for the timing-safe comparison, JWT verify-bypass and plaintext-transport rules, and for pinned actions,
// `eval`, script URLs and HTML sanitizers.
//
// Each rule fixture ends every line that must report with `// fires`; every other line must stay quiet.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { parseScript } from "./parsed-script.ts";
import { analyseJwtVerifyBypass } from "./security-jwt-rule.ts";
import { analysePlaintextTransport } from "./security-plaintext-rule.ts";
import { analyseTimingSafeComparison } from "./security-timing-rule.ts";
import { analyseFixture, analyseProject, REPO_ROOT } from "./test-fixtures.ts";
import type { AnalysisReport } from "./types.ts";

const BIN = join(REPO_ROOT, "bin/gruff-ts");
const TIMING = "security.timing-safe-comparison";
const JWT = "security.jwt-verify-bypass";
const PLAINTEXT = "security.plaintext-transport-literal";
const PATH_TRAVERSAL = "security.path-traversal-candidate";
const UNSAFE_DESERIALIZATION = "security.unsafe-deserialization";
const DEFAULT_ON_RULES = [JWT, PATH_TRAVERSAL, PLAINTEXT, TIMING, UNSAFE_DESERIALIZATION];

const TIMING_SOURCE = `import crypto from "node:crypto";
import { createHash, createHmac, pbkdf2Sync, scryptSync, timingSafeEqual } from "crypto";
const nodeCrypto = require("node:crypto");
const EXPECTED = "fixed";
const ADMIN_HASH = process.env.ADMIN_HASH;

function sign(body: string, key: string): string {
  return createHmac("sha256", key).update(body).digest("hex");
}

const hashPassword = (password: string): string => createHash("sha256").update(password).digest("hex");

export function firing(body: string, key: string, received: string, password: string, stored: string, salt: Buffer): boolean[] {
  const expected = createHmac("sha256", key).update(body).digest("hex");
  const mac = crypto.createHmac("sha256", key);
  mac.update(body);
  return [
    expected === received, // fires
    received != expected, // fires
    crypto.createHmac("sha256", key).update(body).digest("base64") !== received, // fires
    nodeCrypto.createHmac("sha256", key).update(body).digest("hex") == received, // fires
    mac.digest("hex") === received, // fires
    sign(body, key) === received, // fires
    hashPassword(password) === stored, // fires
    createHash("sha256").update(password).digest("hex") === stored, // fires
    pbkdf2Sync(password, salt, 1000, 32, "sha256").toString("hex") === stored, // fires
    scryptSync(password, salt, 32).toString("hex") === stored, // fires
    Buffer.from(expected, "hex").toString("base64") === received, // fires
    \`\${expected}\` === received, // fires
    expected.toLowerCase() === received.toLowerCase(), // fires
    hashPassword(password) === process.env.ADMIN_PASSWORD_HASH, // fires
    hashPassword(password) === ADMIN_HASH, // fires
  ];
}

export function quiet(body: string, key: string, received: Buffer, etag: string, content: string, other: string): boolean[] {
  const expected = createHmac("sha256", key).update(body).digest();
  let rebound = createHmac("sha256", key).update(body).digest("hex");
  rebound = other;
  let cleared = createHmac("sha256", key).update(body).digest("hex");
  const clear = (): void => {
    cleared = other;
  };
  clear();
  var redeclared = createHmac("sha256", key).update(body).digest("hex");
  var redeclared = other;
  const checksum = createHash("sha256").update(content).digest("hex");
  function nestedDigest(): string {
    return createHmac("sha256", key).update(body).digest("hex");
  }
  return [
    timingSafeEqual(expected, received),
    expected.length === 32,
    checksum === etag,
    rebound === other,
    cleared === other,
    redeclared === other,
    createHmac("sha256", key).update(body).digest("hex") === EXPECTED,
    createHmac("sha256", key).update(body).digest("hex") !== undefined,
    createHmac("sha256", key).update(body).digest("hex") === null,
    createHash("sha256").update("password").digest("hex") === etag,
    nestedDigest() === other,
  ];
}

export function shadowed(createHmac: (algorithm: string) => { digest(): string }, received: string): boolean {
  return createHmac("sha256").digest() === received;
}

export function constBesideReset(body: string, key: string, received: string): boolean {
  const signature = createHmac("sha256", key).update(body).digest("hex");
  return signature === received; // fires
}

export function reset(): string {
  let signature = "";
  signature = "unset";
  return signature;
}
`;

const JWT_SOURCE = `import jwt from "jsonwebtoken";
import { decode as decodeToken, verify } from "jsonwebtoken";
import * as jose from "jose";
import { decodeJwt, decodeProtectedHeader, jwtVerify, UnsecuredJWT } from "jose";
import { jwtDecode } from "jwt-decode";
const jsonwebtoken = require("jsonwebtoken");
declare const logger: { info(message: string, value?: unknown): void; warn(value: unknown): void };
const NONE_ONLY = { algorithms: ["none"] };

export function unsignedVerify(token: string, key: string): unknown {
  return jwt.verify(token, key, { algorithms: ["HS256", "none"] }); // fires
}

export function unsignedOptionsName(token: string, key: string): unknown {
  return verify(token, key, NONE_ONLY); // fires
}

export function unsecured(token: string): unknown {
  return UnsecuredJWT.decode(token).payload; // fires
}

export function decodedForAccess(token: string): boolean {
  const claims = jwt.decode(token) as { admin?: boolean } | null; // fires
  return claims?.admin === true;
}

export function decodedInline(token: string): string | undefined {
  return jose.decodeJwt(token).sub; // fires
}

export function decodedRequire(token: string): unknown {
  const { sub } = jsonwebtoken.decode(token, { complete: false }); // fires
  return sub;
}

export function decodedAlias(token: string): unknown {
  const payload = decodeToken(token); // fires
  return { user: payload };
}

export function decodedInCallback(token: string, items: string[]): string[] {
  const claims = decodeJwt(token); // fires
  return items.filter((item) => item === claims.sub);
}

export function decodedDiscarded(token: string): void {
  jwt.decode(token); // fires
}

export function verified(token: string, key: string): unknown {
  return jwt.verify(token, key, { algorithms: ["RS256"] });
}

export async function issuerThenVerify(token: string, keys: Map<string, Uint8Array>): Promise<unknown> {
  const { iss } = decodeJwt(token);
  return jwtVerify(token, keys.get(iss ?? "") ?? new Uint8Array());
}

export async function unrelatedVerification(token: string, other: string, keys: Map<string, Uint8Array>): Promise<unknown> {
  const { iss } = decodeJwt(token); // fires
  return jwtVerify(other, keys.get(iss ?? "") ?? new Uint8Array());
}

export async function returnDecodedClaims(token: string, key: Uint8Array): Promise<unknown> {
  const claims = decodeJwt(token); // fires
  await jwtVerify(token, key);
  return claims;
}

export function loggedOnly(token: string): void {
  const claims = jwt.decode(token);
  logger.info("claims", claims);
  console.log(claims);
}

export function loggedInline(token: string): void {
  logger.warn(jose.decodeJwt(token));
}

export function neverRead(token: string): void {
  const unused = jwt.decode(token);
}

export function headerOnly(token: string): string | undefined {
  return decodeProtectedHeader(token).kid;
}

export function localDecoder(token: string): unknown {
  const jwt = { decode: (value: string) => value.length };
  return jwt.decode(token);
}

export function browserName(token: string): string | undefined {
  return jwtDecode<{ name?: string }>(token).name;
}
`;

const PLAINTEXT_SOURCE = `import axios from "axios";
import got from "got";
import ky from "ky";
import superagent from "superagent";
import http from "node:http";
import { request as undiciRequest } from "undici";
import nodeFetch from "node-fetch";

const API_BASE = "http://api.example.com/v1";
const LOOPBACK = "http://127.0.0.1:8080/health";
const api = axios.create({ baseURL: "http://internal.example.com" }); // fires
const search = got.extend({ prefixUrl: "http://search.example.com" }); // fires

export async function firing(path: string): Promise<void> {
  await fetch("http://example.com/data"); // fires
  await globalThis.fetch(\`http://cdn.example.com/\${path}\`); // fires
  await fetch(API_BASE + path); // fires
  await nodeFetch("http://legacy.example.com"); // fires
  await axios.get("http://payments.example.net/charge?card=4111"); // fires
  await axios({ url: "http://config.example.com/a", method: "post" }); // fires
  await got.post("http://upload.example.com"); // fires
  await ky("http://ky.example.com/items"); // fires
  await superagent.get("http://agent.example.com"); // fires
  http.get("http://node.example.com/status"); // fires
  await undiciRequest("http://undici.example.com:8080/x"); // fires
  await fetch(new URL("/items", "http://items.example.com")); // fires
  await fetch(new URL("http://[2001:db8::1]:8080/").href); // fires
  await fetch("http://127.status.example.com/health"); // fires
  await api.get("http://other.example.com/users"); // fires
  await search("http://direct.example.com/query"); // fires
  let guarded = "http://guarded.example.com/v1";
  if (!guarded) return;
  await fetch(guarded); // fires
}

export async function quiet(host: string, path: string, cache: Map<string, string>): Promise<void> {
  await fetch("https://secure.example.com/data");
  await fetch(LOOPBACK);
  await fetch(new URL("//localhost/status", "http://items.example.com"));
  await fetch(new URL(path, "http://items.example.com"));
  await fetch("http://localhost:3000/api");
  await fetch("http://[::1]:8080/");
  await fetch("http://[0:0:0:0:0:0:0:1]:8080/");
  await fetch("http://[fe80::1]/");
  await fetch("http://[::]/");
  await fetch("http://0.0.0.0:9000/");
  await fetch("http://169.254.169.254/latest/meta-data/");
  await fetch("http://metadata.google.internal/computeMetadata/v1/");
  await fetch("http://app.localhost/");
  await fetch(\`http://\${host}/status\`);
  await fetch("http://" + host + path);
  await fetch("http://%s/status");
  await fetch(path);
  await api.get("/users");
  cache.get("http://cache-key.example.com");
  const parsed = new URL("http://parse.example.com");
  console.log("http://log.example.com", parsed);
  let reassigned = "http://reassigned.example.com";
  reassigned = path;
  await fetch(reassigned);
  // await fetch("http://comment.example.com");
}
`;

// Cross-line flows from request input into a file read and an unsafe deserializer, then one line for each new rule.
const DEFAULT_ON_SOURCE = `import { readFileSync } from "node:fs";
import { createHmac } from "node:crypto";
import jwt from "jsonwebtoken";
declare const nodeSerialize: { unserialize(text: string): unknown };

export function handle(req: { query: { file: string }; body: { serialized: string } }, key: string, received: string, token: string): unknown {
  const requested = req.query.file;
  const contents = readFileSync(requested, "utf8");
  const serializedPayload = req.body.serialized;
  const restored = nodeSerialize.unserialize(serializedPayload);
  const claims = jwt.decode(token);
  const matches = createHmac("sha256", key).update(contents).digest("hex") === received;
  return [restored, claims, matches, fetch("http://payments.example.net/charge?card=4111")];
}
`;

// The safe shapes the two turned-on rules' false-positive guidance recommends: an environment read hoisted to module
// level, a method named away from the filesystem and deserializer vocabulary, a YAML load pinned to a safe schema, and
// bytes read from a fixed file path.
const SAFE_SHAPES_SOURCE = `import { readFileSync } from "node:fs";
import yaml, { JSON_SCHEMA } from "js-yaml";
const CONFIG_DIR = process.env.CONFIG_DIR ?? ".";

export function load(req: { body: { yaml: string; id: string } }, cache: { lookup(key: string): unknown }, codec: { decode(text: string): unknown }): unknown[] {
  const configText = readFileSync(\`\${CONFIG_DIR}/app.yaml\`, "utf8");
  const raw = req.body.yaml;
  const parsed = yaml.load(raw, { schema: JSON_SCHEMA });
  const id = req.body.id;
  const cached = cache.lookup(id);
  const decoded = codec.decode(raw);
  const fileText = readFileSync("data.yaml", "utf8");
  const loaded = yaml.load(fileText);
  return [configText, parsed, cached, decoded, loaded];
}
`;

/**
 * List the lines a fixture marks as reporting.
 *
 * @param source - fixture text whose reporting lines end with `// fires`
 * @returns The one-based numbers of those lines, in order.
 */
function firingLines(source: string): number[] {
  return source.split("\n").flatMap((line, index) => (line.trimEnd().endsWith("// fires") ? [index + 1] : []));
}

/**
 * List the lines one rule reports in a report.
 * Invariant: the order is the report's own deterministic order, so a test may compare it with source order.
 *
 * @param report - analysis report to read
 * @param ruleId - rule whose findings are read
 * @returns The finding lines in report order; a finding without a line counts as line 0.
 */
function ruleLines(report: AnalysisReport, ruleId: string): number[] {
  return report.findings.filter((finding) => finding.ruleId === ruleId).map((finding) => finding.line ?? 0);
}

/**
 * Write files into a fresh temporary project, run a callback there, then remove the project.
 * Side effects: writes the files under the system temporary directory and removes them again.
 *
 * @param files - project-relative paths and their contents
 * @param run - callback that receives the project directory
 * @returns Nothing. The directory is removed even when the callback throws.
 */
function withProject(files: Record<string, string>, run: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "gruff-ts-rubric-"));
  try {
    for (const [file, source] of Object.entries(files)) {
      mkdirSync(dirname(join(dir, file)), { recursive: true });
      writeFileSync(join(dir, file), source);
    }
    run(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/**
 * Run the built CLI in a project and return its exit status and standard output.
 * Side effects: spawns the CLI, which may write a baseline file inside the project directory.
 *
 * @param dir - project directory the command runs in
 * @param args - CLI arguments after the binary
 * @returns The exit status, or -1 when the process did not exit normally, and the captured standard output.
 */
function runCli(dir: string, args: string[]): { status: number; stdout: string } {
  const result = spawnSync("bash", [BIN, ...args], { cwd: dir, encoding: "utf8" });
  return { status: result.status ?? -1, stdout: result.stdout };
}

test("timing-safe comparison reports computed MACs and secret hashes and stays quiet on safe and inert comparisons", () => {
  const report = analyseFixture(TIMING_SOURCE);
  assert.deepEqual(ruleLines(report, TIMING), firingLines(TIMING_SOURCE));
  const finding = report.findings.find((entry) => entry.ruleId === TIMING);
  assert.equal(finding?.message, "Computed HMAC compared with `===` instead of a constant-time comparison.");
  assert.deepEqual(finding?.metadata, { comparison: "===", digest: "hmac" });
});

test("timing comparisons use the module helper only where its binding is visible", () => {
  const source = `import { createHmac } from "node:crypto";
function sign(value: string): string;
function sign(value) {
  if (value) return createHmac("sha256", key).update(value).digest("hex");
  return "";
}
function callback(sign, value) {
  return sign(value) === value;
}
function local(value) {
  function sign(text) { return text.trim(); }
  return sign(value) === value;
}
function check(value) {
  if (preview) {
    const sign = text => text.trim();
    return sign(value) === value;
  }
  return sign(value) === value; // fires
}
const named = function sign(node) { return node.isRoot || sign(node.parent) === node.expected; };
sign(input) === received; // fires
const compute = value => createHmac("sha256", key).update(value).digest("hex");
function compare({ compute }, value) { return compute(value) === value; }
compute(input) === received; // fires
`;
  assert.deepEqual(ruleLines(analyseFixture(source), TIMING), firingLines(source));
});

test("timing comparisons ignore a shadowed namespace and a replaced helper", () => {
  const source = `import * as crypto from "node:crypto";
function preview(crypto, text) {
  return crypto.createHmac(text).digest() === text;
}
const sign = text => crypto.createHmac("sha256", key).update(text).digest("hex");
let format = text => crypto.createHmac("sha256", key).update(text).digest("hex");
format = text => text.trim();
function rename(sign) { sign = other; return sign; }
format(input) === input;
sign(input) === received; // fires
`;
  assert.deepEqual(ruleLines(analyseFixture(source), TIMING), firingLines(source));
});

test("JWT verify-bypass reports unsigned and unverified claims and stays quiet on verified, logged and header reads", () => {
  const report = analyseFixture(JWT_SOURCE);
  assert.deepEqual(ruleLines(report, JWT), firingLines(JWT_SOURCE));
  const messages = report.findings.filter((entry) => entry.ruleId === JWT).map((entry) => entry.message);
  assert.equal(messages[0], "`jsonwebtoken.verify(...)` accepts the unsigned `none` algorithm, so a token with no signature passes.");
  assert.equal(messages[3], "`jsonwebtoken.decode(...)` reads JWT claims without verifying the signature, and this code uses them beyond logging.");
});

test("JWT reads distinguish shadowing from a closure that captures the original claims", () => {
  const source = `import { decodeJwt } from "jose";
function labels(token, rows) {
  const claims = decodeJwt(token);
  console.log(claims);
  return rows.map(claims => claims.label);
}
function names(token, rows) {
  const claims = decodeJwt(token); // fires
  console.log(claims);
  return rows.map(row => claims[row.id]);
}
`;
  assert.deepEqual(ruleLines(analyseFixture(source), JWT), firingLines(source));
});

test("JWT key lookup ignores writes to unrelated parameters with the same name", () => {
  const source = `import { decodeJwt, jwtVerify } from "jose";
function read(token, keys) {
  const { iss } = decodeJwt(token);
  return jwtVerify(token, keys.get(iss));
}
function clean(token) { token = token.trim(); return token; }
function replace(token, keys) {
  const { iss } = decodeJwt(token); // fires
  token = next;
  return jwtVerify(token, keys.get(iss));
}
`;
  assert.deepEqual(ruleLines(analyseFixture(source), JWT), firingLines(source));
});

test("plaintext transport reports remote http:// requests and stays quiet on TLS, loopback, placeholders and inert literals", () => {
  const report = analyseFixture(PLAINTEXT_SOURCE);
  assert.deepEqual(ruleLines(report, PLAINTEXT), firingLines(PLAINTEXT_SOURCE));
  const payments = report.findings.find((entry) => entry.ruleId === PLAINTEXT && entry.metadata["host"] === "payments.example.net");
  assert.deepEqual(payments?.metadata, { host: "payments.example.net", sink: "axios.get" });
  assert.equal(JSON.stringify(report.findings).includes("card=4111"), false);
});

test("requests use the nearest block binding, including inside a closure", () => {
  const source = `const url = "http://localhost/";
if (enabled) {
  const url = "http://remote.example/";
  fetch(url); // fires
  queueMicrotask(() => fetch(url)); // fires
}
fetch(url);
function load(url) {
  if (enabled) {
    let url = "http://inner.example/";
    fetch(url); // fires
  }
  fetch(url);
}
`;
  assert.deepEqual(ruleLines(analyseFixture(source), PLAINTEXT), firingLines(source));
});

test("loop, catch and switch bindings shadow an import only inside their scope", () => {
  const source = `import { get as request } from "node:http";
const url = "http://remote.example/";
for (const request of callbacks) request(url);
try { run(); } catch (request) { request(url); }
switch (mode) {
  case "local":
    const request = callback;
    request(url);
}
request(url); // fires
`;
  assert.deepEqual(ruleLines(analyseFixture(source), PLAINTEXT), firingLines(source));
});

test("only writes to the same binding invalidate a mutable initializer", () => {
  const source = `let url = "http://outer.example/";
if (enabled) {
  let url = "http://inner.example/";
  url = next;
  fetch(url);
}
fetch(url); // fires
function load() {
  if (enabled) { var endpoint = "http://shared.example/"; }
  fetch(endpoint); // fires
  function change() { target = next; }
  let target = "http://changed.example/";
  change();
  fetch(target);
}
`;
  assert.deepEqual(ruleLines(analyseFixture(source), PLAINTEXT), firingLines(source));
});

test("var stays inside a class static block or a TypeScript namespace", () => {
  const source = `const url = "http://outside.example/";
class Client {
  static {
    var url = "http://class.example/";
    fetch(url);
  }
}
namespace Preview {
  var url = "http://namespace.example/";
  fetch(url);
}
fetch(url);
`;
  const requests = analyseFixture(source).findings.filter((finding) => finding.ruleId === PLAINTEXT);
  assert.deepEqual(requests.map((finding) => finding.metadata["host"]), ["class.example", "namespace.example", "outside.example"]);
});

// Distinct call sites can share a fingerprint. Columns keep those occurrences visible to the report and baseline.
test("the three AST rules preserve each occurrence on a shared line", () => {
  const report = analyseFixture(`import { createHmac } from "node:crypto";
import jwt from "jsonwebtoken";
export function checks(token: string, other: string, key: string, input: string): unknown[] {
  const digest = createHmac("sha256", key).update(input).digest("hex");
  return [jwt.decode(token), jwt.decode(other), digest === token, digest === other, fetch("http://one.example.com"), fetch("http://two.example.com")];
}
`);
  const expectedOccurrences = 2;
  for (const ruleId of [JWT, PLAINTEXT, TIMING]) {
    const findings = report.findings.filter((finding) => finding.ruleId === ruleId);
    const columns = findings.map((finding) => finding.column);
    assert.equal(findings.length, expectedOccurrences, ruleId);
    assert.ok(columns.every((column) => column !== undefined), ruleId);
    assert.equal(new Set(columns).size, expectedOccurrences, ruleId);
    assert.equal(new Set(findings.map((finding) => finding.fingerprint)).size, 1, ruleId);
  }
});

// Stable contract: a rubric traversal error reaches the file scanner so a failed worker scan can be retried.
test("the AST rules propagate stack exhaustion to their caller", () => {
  const input = { absolutePath: "rubric.ts", displayPath: "rubric.ts", isScript: true };
  const cases = [
    [JWT_SOURCE, analyseJwtVerifyBypass],
    [PLAINTEXT_SOURCE, analysePlaintextTransport],
    [TIMING_SOURCE, analyseTimingSafeComparison],
  ] as const;
  const failure = new RangeError("Maximum call stack size exceeded");
  for (const [source, analyseRule] of cases) {
    const parsed = parseScript(input, source);
    assert.ok(parsed);
    parsed.sourceFile.getLineAndCharacterOfPosition = () => {
      throw failure;
    };
    assert.throws(() => analyseRule(input, parsed.sourceFile, []), failure);
  }
});

test("a default scan reports the five rules in source files and skips them on test and example paths", () => {
  const report = analyseProject({
    "src/handler.ts": DEFAULT_ON_SOURCE,
    "src/handler.spec.ts": DEFAULT_ON_SOURCE,
    "examples/handler.ts": DEFAULT_ON_SOURCE,
    "src/safe.ts": SAFE_SHAPES_SOURCE,
  });
  const reported = report.findings.filter((finding) => DEFAULT_ON_RULES.includes(finding.ruleId));
  assert.deepEqual(reported.map((finding) => `${finding.filePath}:${finding.line} ${finding.ruleId}`).sort(), [
    "src/handler.ts:10 security.unsafe-deserialization",
    "src/handler.ts:11 security.jwt-verify-bypass",
    "src/handler.ts:12 security.timing-safe-comparison",
    "src/handler.ts:13 security.plaintext-transport-literal",
    "src/handler.ts:8 security.path-traversal-candidate",
  ]);
  const skipped = report.suppressions.filter((row) => row.source === "built-in" && DEFAULT_ON_RULES.includes(row.rule));
  assert.deepEqual([...new Set(skipped.map((row) => row.rule))].sort(), DEFAULT_ON_RULES);
  assert.deepEqual([...new Set(skipped.flatMap((row) => row.paths))].sort(), ["examples/handler.ts", "src/handler.spec.ts"]);
});

test("the hook reports the five rules as ordinary gruff.hook.v2 findings under its exit rules", () => {
  withProject({ "handler.ts": DEFAULT_ON_SOURCE, "safe.ts": SAFE_SHAPES_SOURCE }, (dir) => {
    const safe = JSON.parse(runCli(dir, ["hook", "--format", "json", "--no-config", "safe.ts"]).stdout) as { findings: Array<{ ruleId: string }> };
    assert.deepEqual(safe.findings.filter((finding) => DEFAULT_ON_RULES.includes(finding.ruleId)), []);
    const advisory = runCli(dir, ["hook", "--format", "json", "--no-config", "handler.ts"]);
    const payload = JSON.parse(advisory.stdout) as { contractVersion: string; findings: Array<{ ruleId: string; severity: string }> };
    assert.equal(payload.contractVersion, "gruff.hook.v2");
    assert.deepEqual(payload.findings.filter((finding) => DEFAULT_ON_RULES.includes(finding.ruleId)).map((finding) => finding.ruleId).sort(), DEFAULT_ON_RULES);
    assert.equal(advisory.status, 0);
    assert.equal(runCli(dir, ["hook", "--format", "json", "--no-config", "--fail-on", "warning", "handler.ts"]).status, 1);
  });
});

test("baselines, rule exclusion, config and redaction treat the five rules like any default-on rule", () => {
  withProject({ "src/handler.ts": DEFAULT_ON_SOURCE }, (dir) => {
    const analyse = ["analyse", ".", "--no-config", "--format", "json", "--fail-on", "none"];
    const first = JSON.parse(runCli(dir, [...analyse, "--generate-baseline", "reviewed.json"]).stdout) as AnalysisReport;
    const baselineText = readFileSync(join(dir, "reviewed.json"), "utf8");
    const occurrences = (JSON.parse(baselineText) as { occurrences: Array<{ identity: string; count: number; ruleId: string }> }).occurrences;
    for (const ruleId of DEFAULT_ON_RULES) {
      assert.equal(first.findings.filter((finding) => finding.ruleId === ruleId && finding.fingerprint.length === 16).length, 1, ruleId);
      assert.deepEqual(occurrences.filter((row) => row.ruleId === ruleId).map((row) => [row.count, row.identity.length]), [[1, 16]], ruleId);
    }
    assert.equal(`${baselineText}${JSON.stringify(first)}`.includes("card=4111"), false);

    const matched = JSON.parse(runCli(dir, [...analyse, "--baseline", "reviewed.json"]).stdout) as AnalysisReport;
    assert.equal(matched.findings.some((finding) => DEFAULT_ON_RULES.includes(finding.ruleId)), false);

    writeFileSync(join(dir, "src/handler.ts"), `${DEFAULT_ON_SOURCE}export const ping = fetch("http://status.example.org/ping");\n`);
    const newer = runCli(dir, ["analyse", ".", "--no-config", "--format", "json", "--baseline", "reviewed.json", "--fail-on-new"]);
    assert.equal(newer.status, 1);
    assert.deepEqual((JSON.parse(newer.stdout) as AnalysisReport).findings.filter((finding) => DEFAULT_ON_RULES.includes(finding.ruleId)).map((finding) => finding.ruleId), [PLAINTEXT]);

    const excluded = JSON.parse(runCli(dir, [...analyse, "--exclude-rule", PLAINTEXT]).stdout) as AnalysisReport;
    assert.equal(excluded.findings.some((finding) => finding.ruleId === PLAINTEXT), false);
    writeFileSync(join(dir, ".gruff-ts.yaml"), `schemaVersion: gruff-ts.config.v0.1\nrules:\n  ${TIMING}:\n    enabled: false\n`);
    const configured = JSON.parse(runCli(dir, ["analyse", ".", "--format", "json", "--fail-on", "none"]).stdout) as AnalysisReport;
    assert.deepEqual([...new Set(configured.findings.filter((finding) => DEFAULT_ON_RULES.includes(finding.ruleId)).map((finding) => finding.ruleId))].sort(), DEFAULT_ON_RULES.filter((ruleId) => ruleId !== TIMING));
  });
});

// Positive and quiet shapes of the rules repaired before these rules were added: weak hashing beside checksum names,
// the browser document and timer globals beside same-named objects, XML parser options that do and do not expand
// entities, and a pull_request_target job that runs the pull request's code beside one that only labels it.
const REPAIRED_RULE_FILES: Record<string, string> = {
  "src/crypto.ts": `import * as crypto from "node:crypto";
export function fileChecksum(contents: Buffer): string { return crypto.createHash("md5").update(contents).digest("hex"); }
export function hashPassword(password: string): string { return crypto.createHash("md5").update(password).digest("hex"); }
`,
  "src/browser.ts": `declare const userHtml: string;
export function sinks(clock: { setTimeout(code: string, ms: number): void }): void {
  document.write(userHtml);
  document.write("<p>Loading</p>");
  setTimeout("tick()", 10);
  clock.setTimeout("not the global timer", 10);
}
`,
  "src/xml.ts": `export function parse(req: { body: { xml: string } }): void {
  const xmlText = req.body.xml;
  libxmljs.parseXml(xmlText, { noent: true });
  libxmljs.parseXml(xmlText, { noent: false });
}
`,
  ".github/workflows/triage.yml": `on:
  pull_request_target:
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - run: npm test
  label:
    runs-on: ubuntu-latest
    steps:
      - run: echo labelled
`,
};
const REPAIRED_RULES = [
  "security.document-write",
  "security.github-actions-pull-request-target",
  "security.string-timer",
  "security.weak-crypto",
  "security.xxe-candidate",
];

test("the repaired security rules keep their findings whether the new rules are off, on by default or enabled", () => {
  /**
   * Scan the repaired-rule fixtures with one setting for the five rules and list the repaired rules' findings.
   *
   * @param enabled - true or false to set the five rules explicitly, or undefined to leave them at their defaults
   * @returns Each repaired-rule finding as path, line, rule and fingerprint, in report order.
   */
  const scan = (enabled: boolean | undefined): string[] => {
    const rules = Object.fromEntries(DEFAULT_ON_RULES.map((ruleId) => [ruleId, { enabled }]));
    const report = analyseProject(REPAIRED_RULE_FILES, enabled === undefined ? {} : { config: { rules } });
    return report.findings.filter((finding) => REPAIRED_RULES.includes(finding.ruleId)).map((finding) => `${finding.filePath}:${finding.line} ${finding.ruleId} ${finding.fingerprint}`);
  };
  const off = scan(false);
  assert.deepEqual(off.map((row) => row.split(" ").slice(0, 2).join(" ")), [
    ".github/workflows/triage.yml:2 security.github-actions-pull-request-target",
    "src/browser.ts:3 security.document-write",
    "src/browser.ts:5 security.string-timer",
    "src/crypto.ts:3 security.weak-crypto",
    "src/xml.ts:3 security.xxe-candidate",
  ]);
  assert.deepEqual(scan(undefined), off);
  assert.deepEqual(scan(true), off);
});

// GitHub ignores letter case in owner names, and npm accepts every form of repository address below.
test("unpinned-action skips the owner that package.json names and still reports other owners", () => {
  const cases: Array<[unknown, string[]]> = [
    ["https://github.com/acme/tool", ["acme-tools/setup"]],
    [{ type: "git", url: "git+ssh://git@github.com/acme/tool.git" }, ["acme-tools/setup"]],
    ["github:acme/tool", ["acme-tools/setup"]],
    ["git@github.com:acme/tool.git", ["acme-tools/setup"]],
    ["https://not-github.com/acme/tool", ["Acme/shared", "acme-tools/setup"]],
    ["https://example.org/github.com/acme/tool", ["Acme/shared", "acme-tools/setup"]],
    ["acme/tool", ["acme-tools/setup"]],
    ["https://gitlab.com/acme/tool", ["Acme/shared", "acme-tools/setup"]],
    ["gitlab:acme/tool", ["Acme/shared", "acme-tools/setup"]],
    [undefined, ["Acme/shared", "acme-tools/setup"]],
  ];
  for (const [repository, thirdParty] of cases) {
    const report = analyseProject({
      "package.json": JSON.stringify({ name: "tool", repository }),
      ".github/workflows/ci.yml": "on: push\njobs:\n  build:\n    steps:\n      - uses: Acme/shared@v1\n      - uses: acme-tools/setup@v1\n",
    });
    const reported = report.findings.filter((finding) => finding.ruleId === "security.github-actions-unpinned-action");
    assert.deepEqual(reported.map((finding) => finding.metadata.action), thirdParty, JSON.stringify(repository));
  }
});

// Another window's `eval` runs code as well. Only the receiver's name tells it from a method such as `redis.eval(script)`.
test("eval-call reports eval on a window but not on other objects", () => {
  const source = `chrome.devtools.inspectedWindow.eval(script); // fires
frame.contentWindow?.eval(script); // fires
document.defaultView!.eval(script); // fires
win.eval(script); // fires
run(...eval(script)); // fires
(window as any).eval(script); // fires
(<any>window).eval(script); // fires
(frame.contentWindow as unknown as { eval(code: string): void })?.eval(script); // fires
(typeof window === "undefined" ? global : window).eval(script); // fires
((parent || top) as any)!.eval(script); // fires
(window as any)
  .eval(script); // fires
(window as any).eval("1 + 1");
(redis as any).eval(script);
(redis || memcached).eval(script);
(window.parent as any).eval(script); // fires
(self as any).eval(script); // fires
window["parent"].eval(script); // fires
frame["contentWindow"].eval(script); // fires
redis["parent"].eval(script);
window[name].eval(script);
(node.parent as Scope).eval(scope);
(node.parent ?? node).eval(scope);
(compiler.global as any).eval(scope);
redis.eval(script);
this.eval(script);
`;
  assert.deepEqual(ruleLines(analyseFixture(source), "security.eval-call"), firingLines(source));
});

// The scheme alone is a check. Text behind it is a script, also when it starts with another quote or is joined by `concat`.
test("javascript-url reports a script behind the scheme however it is written", () => {
  const source = `link.href = 'javascript:"use strict";run()'; // fires
link.href = "javascript:".concat(input); // fires
link.href = "javascript:" + input; // fires
const isBlocked = ['javascript:', "data:"].includes(link.protocol);
`;
  assert.deepEqual(ruleLines(analyseFixture(source), "security.javascript-url"), firingLines(source));
});

// A sanitizer that lets scripts through cleans nothing. Options that only remove more keep the call safe.
test("inner-html reports a sanitizer whose options let scripts through", () => {
  const source = `import DOMPurify from "dompurify"; import sanitizeHtml from "sanitize-html";
export function show(target: HTMLElement, html: string): void {
  target.innerHTML = sanitizeHtml(html, { allowedTags: false }); // fires
  target.innerHTML = sanitizeHtml(html, { allowedAttributes: { a: ["href", "onclick"] } }); // fires
  target.innerHTML = sanitizeHtml(html, { allowedAttributes: { a: ["on*"] } }); // fires
  target.innerHTML = sanitizeHtml(html, { allowedAttributes: { a: ["O*"] } }); // fires
  target.innerHTML = sanitizeHtml(html, { allowedAttributes: { a: ["*click"] } }); // fires
  target.innerHTML = sanitizeHtml(html, { allowedAttributes: { a: [{ name: "on*", values: ["go()"] }] } }); // fires
  target.innerHTML = sanitizeHtml(html, { allowedAttributes: { a: ["href", "data-*", "aria-*"] } });
  target.innerHTML = DOMPurify.sanitize(html, { ADD_TAGS: ["script"] }); // fires
  target.innerHTML = DOMPurify.sanitize(html, { ADD_TAGS: ["iframe"], FORBID_TAGS: ["script"] });
  target.innerHTML = sanitizeHtml(html, { allowedTags: ["b"], nonTextTags: ["style", "script"] });
  target.innerHTML = sanitizeHtml(html, options); // fires
  target.innerHTML = DOMPurify.sanitize(html, { ...options }); // fires
  target.innerHTML = sanitizeHtml(html, { allowedTags: permittedTags }); // fires
}
`;
  assert.deepEqual(ruleLines(analyseFixture(source), "security.inner-html"), firingLines(source));
});
