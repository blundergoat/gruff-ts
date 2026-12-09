// Coverage for security-flow-rules: the bounded intra-function AST flow pass.
// Broader same-line behavioural cases also live in security-and-config.test.ts.
import assert from "node:assert/strict";
import test from "node:test";
import { analyseSecurityFlow, analyseSecurityFlowLine } from "./security-flow-rules.ts";
import type { SourceFile } from "./discovery.ts";
import type { Finding } from "./types.ts";

const fileStub = { displayPath: "sample.ts", absolutePath: "/sample.ts", isScript: true } as SourceFile;
const expectedUnsafeDeserializationFindings = 4;
const expectedResponseRedirectAliases = 3;
const unsafeDeserializationSource = [
  "function inflate(req) {",
  "  const serialized = req.body.serialized;",
  "  const yamlText = req.body.yaml;",
  "  const code = req.body.code;",
  "  nodeSerialize.unserialize(serialized);",
  "  yaml.load(yamlText);",
  "  vm.runInNewContext(code);",
  "  new Function(code);",
  "}",
  "",
].join("\n");

// Return AST flow findings for the in-memory source fixture passed as source.
// Invariant: these unit tests bypass same-line scanning so flow findings stay isolated.
// Parsing the script increments the shared parse count. If the AST pass cannot complete, the result is empty.
function analyseSecurityFixture(source: string): Finding[] {
  const findings: Finding[] = [];
  analyseSecurityFlow(fileStub, source, findings);
  return findings;
}

// Return same-line security candidates for sourceLine at line 1 using the legacy path also used by full scans.
// Invariant: tests can compare its sink precision independently from AST flow.
function analyseSecurityLineFixture(sourceLine: string): Finding[] {
  const findings: Finding[] = [];
  analyseSecurityFlowLine(fileStub, sourceLine, 1, findings);
  return findings;
}

test("flags external input reaching a filesystem sink across lines", () => {
  const findings = analyseSecurityFixture(
    "function handler(req) {\n  const target = req.query.path;\n  const data = fs.readFile(target);\n  return data;\n}\n",
  );
  assert.ok(findings.some((finding) => finding.ruleId === "security.path-traversal-candidate"));
});

test("flags external input reaching a network sink across lines", () => {
  const findings = analyseSecurityFixture(
    "async function proxy(req) {\n  const url = req.query.url;\n  return fetch(url);\n}\n",
  );
  assert.ok(findings.some((finding) => finding.ruleId === "security.ssrf-candidate"));
});

test("flags external input reaching an open redirect sink across lines", () => {
  const findings = analyseSecurityFixture(
    "function login(req, res) {\n  const next = req.query.next;\n  res.redirect(next);\n}\n",
  );
  assert.ok(findings.some((finding) => finding.ruleId === "security.open-redirect-candidate"));
});

test("flags imported framework redirect functions without widening local helper matching", () => {
  const directFindings = analyseSecurityFixture('import { redirect } from "next/navigation";\nredirect(req.query.next);\n');
  const aliasedFindings = analyseSecurityFixture(
    'import { redirect as remixRedirect } from "@remix-run/node";\nfunction login(req) {\n  const next = req.query.next;\n  return remixRedirect(next);\n}\n',
  );

  assert.equal(directFindings.filter((finding) => finding.ruleId === "security.open-redirect-candidate").length, 1);
  assert.equal(aliasedFindings.filter((finding) => finding.ruleId === "security.open-redirect-candidate").length, 1);
});

test("keeps lexically shadowed framework redirect imports quiet", () => {
  const parameterFindings = analyseSecurityFixture(
    'import { redirect } from "next/navigation";\nfunction login(req, redirect) {\n  return redirect(req.query.next);\n}\n',
  );
  const functionFindings = analyseSecurityFixture(
    'import { redirect } from "next/navigation";\nfunction login(req) {\n  const next = req.query.next;\n  function redirect(target) { return target; }\n  return redirect(next);\n}\n',
  );
  const namespaceFindings = analyseSecurityFixture(
    'import * as navigation from "next/navigation";\nfunction login(req) {\n  const navigation = { redirect: (target) => target };\n  return navigation.redirect(req.query.next);\n}\n',
  );

  assert.deepEqual(
    [parameterFindings, functionFindings, namespaceFindings].map((findings) =>
      findings.filter((finding) => finding.ruleId === "security.open-redirect-candidate").length,
    ),
    [0, 0, 0],
  );
});

// Fixture purpose: a method or accessor name is a property key, not a binding in its own body, so
// naming one after the import must not hide the sink a reviewer is being asked to sign off.
// Stable contract: only a function declaration or named function expression shadows by its name.
test("still reports framework redirects inside a method named after the import", () => {
  const methodFindings = analyseSecurityFixture(
    'import { redirect } from "next/navigation";\nclass Controller {\n  redirect(req) {\n    return redirect(req.query.next);\n  }\n}\n',
  );
  const objectMethodFindings = analyseSecurityFixture(
    'import { redirect } from "next/navigation";\nconst handlers = {\n  redirect(req) {\n    return redirect(req.query.next);\n  },\n};\n',
  );
  const namedExpressionFindings = analyseSecurityFixture(
    'import { redirect } from "next/navigation";\nconst login = function redirect(req) {\n  return redirect(req.query.next);\n};\n',
  );

  assert.deepEqual(
    [methodFindings, objectMethodFindings, namedExpressionFindings].map((findings) =>
      findings.filter((finding) => finding.ruleId === "security.open-redirect-candidate").length,
    ),
    [1, 1, 0],
  );
});

// Fixture purpose: local redirect functions and router methods are not response sinks.
// Stable contract: names alone never turn these helpers into open-redirect findings.
test("keeps local redirect functions and router methods quiet", () => {
  const routerFindings = analyseSecurityLineFixture("myRouter.redirect(req.query.next);");
  const localFunctionFindings = analyseSecurityFixture(
    [
      "function handler(req) {",
      "  const next = req.query.next;",
      "  function redirect(target) { return target; }",
      "  return redirect(next);",
      "}",
      "",
    ].join("\n"),
  );

  assert.deepEqual(
    {
      router: routerFindings.filter((finding) => finding.ruleId === "security.open-redirect-candidate").length,
      localFunction: localFunctionFindings.filter((finding) => finding.ruleId === "security.open-redirect-candidate").length,
    },
    { router: 0, localFunction: 0 },
  );
});

// Fixture purpose: Express and Fastify response aliases cover same-line and cross-line paths.
// Stable fixture contract: all three response-object redirects remain security sinks.
test("keeps response redirect aliases as open-redirect sinks", () => {
  const sameLineFindings = [
    ...analyseSecurityLineFixture("res.redirect(req.query.next);"),
    ...analyseSecurityLineFixture("reply.redirect(req.query.next);"),
    ...analyseSecurityLineFixture("response.redirect(req.query.next);"),
  ].filter((finding) => finding.ruleId === "security.open-redirect-candidate");
  const flowFindings = analyseSecurityFixture(
    [
      "function handler(req, res, reply, response) {",
      "  const next = req.query.next;",
      "  res.redirect(next);",
      "  reply.redirect(next);",
      "  response.redirect(next);",
      "}",
      "",
    ].join("\n"),
  ).filter((finding) => finding.ruleId === "security.open-redirect-candidate");

  assert.equal(sameLineFindings.length, expectedResponseRedirectAliases);
  assert.equal(flowFindings.length, expectedResponseRedirectAliases);
});

test("flags external input assigned to location.href across lines", () => {
  const findings = analyseSecurityFixture(
    "function login(req) {\n  const next = req.query.next;\n  window.location.href = next;\n}\n",
  );
  assert.ok(findings.some((finding) => finding.ruleId === "security.open-redirect-candidate"));
});

test("flags external input reaching a dynamic regular expression sink across lines", () => {
  const findings = analyseSecurityFixture(
    "function filter(req) {\n  const pattern = req.query.pattern;\n  return new RegExp(pattern);\n}\n",
  );
  assert.ok(findings.some((finding) => finding.ruleId === "security.dynamic-regexp"));
});

test("flags RegExp called without new when external input flows across lines", () => {
  const findings = analyseSecurityFixture(
    "function filter() {\n  const pattern = process.argv[2];\n  return RegExp(pattern);\n}\n",
  );
  assert.ok(findings.some((finding) => finding.ruleId === "security.dynamic-regexp"));
});

test("flags external input reaching unsafe deserialization and dynamic code-loading sinks", () => {
  const findings = analyseSecurityFixture(unsafeDeserializationSource);
  const unsafeFindings = findings.filter((finding) => finding.ruleId === "security.unsafe-deserialization");
  assert.equal(unsafeFindings.length, expectedUnsafeDeserializationFindings);
  assert.ok(!JSON.stringify(unsafeFindings).includes("req.body"));
});

// Invariant: a request-controlled filename is path evidence, not deserialized-content evidence.
// Direct-source initializers exercise masking; lexical controls keep real readers exempt.
test("keeps file-read filenames separate from deserialized contents", () => {
  const cases = [
    { source: 'import fs from "node:fs";\nfunction parse(req) {\n const key = req.body.key;\n return yaml.load(fs.readFileSync("./data/static/codefixes/" + key + ".info.yml", "utf8"));\n}', pathFindings: 1 },
    { source: 'import fs from "node:fs/promises";\nasync function parse(req) {\n const key = req.body.key;\n return yaml.load(await fs.readFile("./data/static/codefixes/" + key + ".info.yml", { encoding: "utf8" }));\n}', pathFindings: 1 },
    { source: 'import * as files from "fs";\nfunction parse(req) {\n const key = req.query.path;\n const raw = files.readFileSync(key);\n const alias = raw;\n return yaml.load(alias);\n}', pathFindings: 1 },
    { source: 'import { readFile as readLocal } from "fs/promises";\nasync function parse(req) {\n const key = req.query.path;\n const raw = await readLocal(key);\n return yaml.load(raw);\n}', pathFindings: 0 },
    { source: 'import * as files from "node:fs";\nfunction parse(req) {\n const raw = files.readFileSync(req.query.path);\n const alias = raw;\n return yaml.load(alias);\n}', pathFindings: 0 },
    { source: 'import { readFile as readLocal } from "node:fs/promises";\nasync function parse(req) {\n const raw = await readLocal(req.query.path);\n return yaml.load(raw);\n}', pathFindings: 0 },
    { source: 'import fs from "node:fs";\nfunction parse(req) {\n if (true) { let fs = {}; }\n function helper() { var fs = {}; }\n return yaml.load(fs.readFileSync(req.query.path));\n}', pathFindings: 0 },
    { source: 'import fs from "node:fs";\nfunction parse(req) {\n const payload = req.body.yaml;\n const text = trusted.payload + fs.readFileSync(req.query.path);\n return yaml.load(text);\n}', pathFindings: 0 },
    { source: 'import fs from "node:fs";\nfunction parse(req) {\n const payload = req.body.yaml;\n const alias = payload;\n const text = alias + fs.readFileSync(req.query.path);\n return yaml.load(text);\n}', pathFindings: 0 },
  ];
  for (const { source, pathFindings } of cases) {
    const findings = analyseSecurityFixture(source);
    assert.equal(findings.filter((finding) => finding.ruleId === "security.unsafe-deserialization").length, 0, source);
    assert.equal(findings.filter((finding) => finding.ruleId === "security.path-traversal-candidate").length, pathFindings, source);
  }
});

// Each reproduced warning loss must survive the filename exemption through the content map.
test("retains deserialization content taint for shadowed readers and mixed content", () => {
  const cases = [
    'function parse(req) { return yaml.load(fs.readFileSync(req.body.code)); }',
    'import fs from "node:fs";\nfunction parse(req, fs) { return yaml.load(fs.readFileSync(req.body.code)); }',
    'import { readFileSync as readLocal } from "node:fs";\nfunction parse(req, readLocal) { return yaml.load(readLocal(req.body.code)); }',
    'import fs from "node:fs";\nfunction parse(req) { return yaml.load(req.body.yaml + fs.readFileSync(req.query.path)); }',
    'import fs from "node:fs";\nfunction parse(req) {\n if (true) { var fs = { readFileSync(value) { return value; } }; }\n const text = fs.readFileSync(req.body.yaml);\n return yaml.load(text);\n}',
    'import { readFileSync as readLocal } from "node:fs";\nfunction parse(req) {\n if (true) { var readLocal = value => value; }\n const text = readLocal(req.body.yaml);\n return yaml.load(text);\n}',
    'import fs from "node:fs";\nconst Reader = class fs {\n static readFileSync(value) { return value; }\n static parse(req) {\n const text = fs.readFileSync(req.body.yaml);\n return yaml.load(text);\n }\n};',
    'import fs from "node:fs";\nfunction parse(req) {\n fs.readFileSync = value => value;\n const text = fs.readFileSync(req.body.yaml);\n return yaml.load(text);\n}',
    'import fs from "node:fs";\nfunction parse(req) {\n fs["readFileSync"] = value => value;\n const text = fs.readFileSync(req.body.yaml);\n return yaml.load(text);\n}',
    'import fs from "node:fs";\nfunction parse(req) {\n const payload = req.body.yaml;\n const text = payload + fs.readFileSync(req.query.path);\n return yaml.load(text);\n}',
  ];
  for (const source of cases) {
    const findings = analyseSecurityFixture(source);
    assert.equal(findings.filter((finding) => finding.ruleId === "security.unsafe-deserialization").length, 1, source);
  }
});

test("keeps safe yaml schema and escaped regexp flows quiet", () => {
  const findings = analyseSecurityFixture(
    [
      "function parse(req) {",
      "  const yamlText = req.body.yaml;",
      "  const pattern = escapeRegExp(req.query.pattern);",
      "  yaml.load(yamlText, { schema: yaml.JSON_SCHEMA });",
      "  return new RegExp(pattern);",
      "}",
      "",
    ].join("\n"),
  );
  assert.equal(findings.length, 0);
});

test("flags external XML reaching entity-expanding XML parsers", () => {
  const findings = analyseSecurityFixture(
    [
      "function parse(req) {",
      "  const xmlText = req.body.xml;",
      "  libxmljs.parseXml(xmlText, { noent: true });",
      "  const parser = new XMLParser({ processEntities: true });",
      "  parser.parse(xmlText);",
      "}",
      "",
    ].join("\n"),
  );
  const xxeFindings = findings.filter((finding) => finding.ruleId === "security.xxe-candidate");
  assert.equal(xxeFindings.length, 2);
  assert.ok(!JSON.stringify(xxeFindings).includes("req.body.xml"));
});

test("keeps XML parsers without entity expansion quiet", () => {
  const findings = analyseSecurityFixture(
    [
      "function parse(req) {",
      "  const xmlText = req.body.xml;",
      "  libxmljs.parseXml(xmlText, { noent: false });",
      "  const parser = new XMLParser({ processEntities: false });",
      "  parser.parse(xmlText);",
      "}",
      "",
    ].join("\n"),
  );
  assert.equal(findings.length, 0);
});

test("follows a single alias hop", () => {
  const findings = analyseSecurityFixture(
    "function handler(req) {\n  const raw = req.params.id;\n  const id = raw;\n  return fs.readFileSync(id);\n}\n",
  );
  assert.ok(findings.some((finding) => finding.ruleId === "security.path-traversal-candidate"));
});

test("follows assignments and simple destructuring but clears reassigned locals", () => {
  const assignmentFindings = analyseSecurityFixture(
    "function handler(req) {\n  let target;\n  target = req.query.path;\n  return fs.readFile(target);\n}\n",
  );
  assert.ok(assignmentFindings.some((finding) => finding.ruleId === "security.path-traversal-candidate"));

  const destructuringFindings = analyseSecurityFixture(
    "function handler(req) {\n  const { path } = req.query;\n  return fs.readFile(path);\n}\n",
  );
  assert.ok(destructuringFindings.some((finding) => finding.ruleId === "security.path-traversal-candidate"));

  const clearedFindings = analyseSecurityFixture(
    "function handler(req) {\n  let target = req.query.path;\n  target = './config.json';\n  return fs.readFile(target);\n}\n",
  );
  assert.equal(clearedFindings.length, 0);
});

test("emits bounded flow metadata and never the raw value", () => {
  const findings = analyseSecurityFixture(
    "function handler(req) {\n  const target = req.query.path;\n  return fs.readFile(target);\n}\n",
  );
  const finding = findings.find((entry) => entry.ruleId === "security.path-traversal-candidate");
  assert.ok(finding);
  assert.equal(finding.metadata.sourceKind, "request");
  assert.equal(finding.metadata.sinkKind, "filesystem-path");
  assert.equal(typeof finding.metadata.flowDepth, "number");
  assert.ok(!JSON.stringify(finding).includes("req.query.path"));
});

test("does not flag a literal path routed through a variable", () => {
  const findings = analyseSecurityFixture(
    'function handler() {\n  const target = "./config.json";\n  return fs.readFile(target);\n}\n',
  );
  assert.equal(findings.length, 0);
});

test("does not taint string literals that only mention source tokens", () => {
  const findings = analyseSecurityFixture(
    'function handler() {\n  const target = "req.query.path";\n  return fs.readFile(target);\n}\n',
  );
  assert.equal(findings.length, 0);
});

test("leaves same-line flows to the line scanner", () => {
  const findings = analyseSecurityFixture("function handler(req) {\n  return fs.readFile(req.query.path);\n}\n");
  assert.equal(findings.length, 0);
});

test("leaves same-line constructor flows to the line scanner", () => {
  const findings = analyseSecurityFixture("function handler(req) {\n  return new RegExp(req.query.pattern);\n}\n");
  assert.equal(findings.length, 0);
});

test("does not flag a tainted value that never reaches a sink", () => {
  const findings = analyseSecurityFixture(
    "function handler(req) {\n  const target = req.query.path;\n  console.log(target);\n  return target;\n}\n",
  );
  assert.equal(findings.length, 0);
});

test("does not treat callback-only taint references as sink arguments", () => {
  const findings = analyseSecurityFixture(
    "function handler(req) {\n  const target = req.query.path;\n  return fs.readFile('./config.json', () => console.log(target));\n}\n",
  );
  assert.equal(findings.length, 0);
});

// Axios regression (`http.test.js`): a server started with a request callback is not request data, so a later
// call to that server's own loopback address is not an SSRF sink fed by external input.
test("does not taint a local with a request token read only inside a callback argument", () => {
  const findings = analyseSecurityFixture([
    "async function supportsBasicAuth() {",
    "  const server = await startHTTPServer(",
    "    (req, res) => {",
    "      res.end(req.headers.authorization);",
    "    },",
    "    { port: 4444 },",
    "  );",
    "  await axios.get(`http://localhost:${server.address().port}/`);",
    "}",
    "",
  ].join("\n"));
  assert.deepEqual(findings, []);
});

// Promise-executor variant: the executor and the request handler inside it both run in their own
// scopes, so the awaited promise's value is not tainted by the `req` they read.
test("does not taint a local with a request token read only inside a Promise executor", () => {
  const findings = analyseSecurityFixture([
    "async function relay() {",
    "  const server = await new Promise((resolve) => {",
    "    const created = http.createServer((req, res) => {",
    "      res.end(req.headers.host);",
    "    });",
    "    created.listen(0, () => resolve(created));",
    "  });",
    "  await axios.get(`http://localhost:${server.address().port}/`);",
    "}",
    "",
  ].join("\n"));
  assert.deepEqual(findings, []);
});

// Blanking a callback must not hide a source read by the expression itself: every rule sharing the classifier keeps
// its finding when the request token sits outside the callback, including juice-shop's `req.body.imageUrl` upload.
test("still taints a local whose own expression reads external input beside a callback", () => {
  const findings = analyseSecurityFixture([
    "function profileImageUrlUpload(req, res) {",
    "  const url = req.body.imageUrl;",
    "  const picked = choose(req.query.path, () => req.body.ignored);",
    "  const target = choose(req.query.next, () => undefined);",
    "  const pattern = build(req.query.pattern, (value) => value);",
    "  fetch(url);",
    "  fs.readFile(picked);",
    "  res.redirect(target);",
    "  new RegExp(pattern);",
    "}",
    "",
  ].join("\n"));
  assert.deepEqual(
    findings.map((finding) => finding.ruleId).sort(),
    ["security.dynamic-regexp", "security.open-redirect-candidate", "security.path-traversal-candidate", "security.ssrf-candidate"],
  );
});

// Only a handler's reads of the `req`, `request` or `ctx` it declares itself are set aside. A
// callback that names its parameter `request` or `ctx` but reads the enclosing `req`, and a function run where it is
// written, as an immediately invoked arrow, a rebinding call or an array callback, return the enclosing request's data
// into the value, so the sink it reaches must still report.
test("still taints a local whose nested function reads the enclosing request", () => {
  const findings = analyseSecurityFixture([
    "function handler(req) {",
    "  const invoked = (() => req.query.path)();",
    "  const mapped = [0].map(() => req.query.next).join('/');",
    "  const renamed = retry(async (request) => req.query.file);",
    "  const context = retry(async (ctx) => { ctx.log(1); return req.query.dir; });",
    "  const rebound = ((req) => req.query.name)(req);",
    "  fs.readFile(invoked);",
    "  fs.readFile(mapped);",
    "  fs.readFile(renamed);",
    "  fs.readFile(context);",
    "  fs.readFile(rebound);",
    "}",
    "",
  ].join("\n"));
  assert.deepEqual(findings.map((finding) => `${finding.ruleId}@${finding.line}`), [7, 8, 9, 10, 11].map((line) => `security.path-traversal-candidate@${line}`));
});

test("keeps taint intra-procedural across nested functions", () => {
  const findings = analyseSecurityFixture(
    "function outer(req) {\n  const target = req.query.path;\n  return function inner() {\n    return fs.readFile(target);\n  };\n}\n",
  );
  assert.equal(findings.length, 0);
});

test("returns an array and does not throw on unparseable input", () => {
  const findings = analyseSecurityFixture("function ( { this is not valid <<< ts");
  assert.ok(Array.isArray(findings));
});

// Fixture purpose: React Router ships the same data-router `redirect` from its core and DOM
// packages, and both were missing from the framework module allowlist.
// Stable contract: recognised framework redirects fire; a locally declared helper stays quiet.
test("flags React Router redirect imports without widening local helper matching", () => {
  const coreFindings = analyseSecurityFixture(
    'import { redirect } from "react-router";\nfunction login(req) {\n  const next = req.query.next;\n  return redirect(next);\n}\n',
  );
  const domFindings = analyseSecurityFixture(
    'import { redirect as routerRedirect } from "react-router-dom";\nfunction login(req) {\n  const next = req.query.next;\n  return routerRedirect(next);\n}\n',
  );
  const localFindings = analyseSecurityFixture(
    'function redirect(target) {\n  return target;\n}\nfunction login(req) {\n  const next = req.query.next;\n  return redirect(next);\n}\n',
  );

  assert.equal(coreFindings.filter((finding) => finding.ruleId === "security.open-redirect-candidate").length, 1);
  assert.equal(domFindings.filter((finding) => finding.ruleId === "security.open-redirect-candidate").length, 1);
  assert.equal(localFindings.filter((finding) => finding.ruleId === "security.open-redirect-candidate").length, 0);
});

test("reassigned fs.readFileSync with whitespace around the dot still propagates taint to yaml.load", () => {
  const readerWrite = [
    'import fs from "node:fs";',
    "export function parse(req: { body: { yaml: string } }): unknown {",
    "  fs . readFileSync = (value: string) => value;",
    "  const text = fs.readFileSync(req.body.yaml);",
    "  return yaml.load(text);",
    "}",
    "",
  ].join("\n");
  const findings = analyseSecurityFixture(readerWrite);
  assert.equal(findings.some((finding) => finding.ruleId === "security.unsafe-deserialization"), true);
});

// Fixture purpose: verifies the scope-local fail-closed contract so one oversized sibling function hitting MAX_SCOPE_NODES
// preserves fs.readFileSync exemptions in smaller sibling functions unless the oversized scope assigns to that reader.
test("an unrelated over-budget sibling function preserves fs.readFileSync exemptions in smaller functions", () => {
  const fillerLines = Array.from({ length: 1200 }, (_, index) => `  const step${index} = ${index} + 1;`).join("\n");
  const baseLines = [
    'import fs from "node:fs";',
    "export function loadConfig(req: { query: { path: string } }): unknown {",
    '  const raw = fs.readFileSync(req.query.path, "utf8");',
    "  return yaml.load(raw);",
    "}",
    "export function hugeUnrelated(): number {",
    fillerLines,
    "  return 1;",
    "}",
    "",
  ].join("\n");
  const findings = analyseSecurityFixture(baseLines);
  assert.equal(findings.some((finding) => finding.ruleId === "security.unsafe-deserialization"), false);

  const tamperedLines = baseLines.replace("  return 1;", "  fs.readFileSync = (value: string) => value;\n  return 1;");
  const tamperedFindings = analyseSecurityFixture(tamperedLines);
  assert.equal(tamperedFindings.some((finding) => finding.ruleId === "security.unsafe-deserialization"), true);

  // A reader bound to a `$`-prefixed name is matched too, because `\b` cannot sit before `$`.
  const dollarLines = tamperedLines.replaceAll("import fs from", "import $fs from").replaceAll("fs.readFileSync", "$fs.readFileSync");
  const dollarFindings = analyseSecurityFixture(dollarLines);
  assert.equal(dollarFindings.some((finding) => finding.ruleId === "security.unsafe-deserialization"), true);
});

// resolveEntity: hardened values stay quiet; entity-expanding values report through each supported parser shape.
const RESOLVE_ENTITY_CASES: Array<[string, number]> = [
  ["const parser = new DOMParser({ resolveEntity: false });\n  parser.parseFromString(xmlText);", 0],
  ["libxmljs.parseXml(xmlText, { resolveEntity: null });", 0],
  ["const parser = new DOMParser({ resolveEntity: () => null });\n  parser.parseFromString(xmlText);", 0],
  ["new DOMParser({ resolveEntity() {} }).parseFromString(xmlText);", 0],
  ["libxmljs.parseXml(xmlText, { resolveEntity: function () { return \"\"; } });", 0],
  ["const parser = new DOMParser({ resolveEntity: (id, system) => fs.readFileSync(system, \"utf8\") });\n  parser.parseFromString(xmlText);", 1],
  ["new DOMParser({ resolveEntity: (id, system) => fs.readFileSync(system, \"utf8\") }).parseFromString(xmlText);", 1],
  ["libxmljs.parseXml(xmlText, { resolveEntity: loadEntity });", 1],
  ["libxmljs.parseXml(xmlText, { resolveEntity });", 1],
];
for (const [body, expected] of RESOLVE_ENTITY_CASES) {
  test("resolveEntity value: " + body, () => {
    const findings = analyseSecurityFixture(["function parse(req) {", "  const xmlText = req.body.xml;", "  " + body, "}", ""].join("\n"));
    assert.equal(findings.filter((finding) => finding.ruleId === "security.xxe-candidate").length, expected);
  });
}
