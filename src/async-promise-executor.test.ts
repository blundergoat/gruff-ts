// Promise executors can reject their own async result without settling the promise the caller received.
import assert from "node:assert/strict";
import test from "node:test";
import { analyseFixture } from "./test-fixtures.ts";

const ruleId = "waste.async-promise-executor";

/**
 * Scan one script through the same parser and configured rule passes as the CLI.
 * @param source - TypeScript with a candidate Promise constructor.
 * @returns Only the warnings from the enabled executor check.
 */
function warnings(source: string) {
  const report = analyseFixture(source, { config: { rules: { [ruleId]: { enabled: true } } } });
  assert.deepEqual(report.diagnostics, [], source);
  return report.findings.filter((finding) => finding.ruleId === ruleId);
}

test("settlement arguments evaluate before either callback can run", () => {
  const source = `new Promise<object>(async (resolve, reject) => {
  if (response.ok) return resolve(await response.json());
  return reject(await response.json());
});
new Promise(async function (ok, fail) {
  fail(wrap(await getError()));
});`;
  assert.equal(analyseFixture(source).findings.some((finding) => finding.ruleId === ruleId), false);
  const found = warnings(source);
  assert.deepEqual(found.map((item) => item.line), [2, 6]);
  assert.match(found[0]?.message ?? "", /json\(\).*pending/);
  assert.match(found[1]?.message ?? "", /getError\(\)/);
  assert.match(found[0]?.remediation ?? "", /outside.*reject.*callback/i);
});

test("a queued resolver can settle the promise, but an unrelated timer cannot", () => {
  const found = warnings(`new Promise(async (resolve, reject) => {
  const timeout = setTimeout(() => reject(new Error("timeout")), 5000);
  await send();
});
new Promise(async (ok, fail) => {
  const expire = () => fail(error);
  setTimeout(expire, 5000);
  await send();
});
new Promise(async (ok, fail) => {
  setTimeout(() => log(), 5000);
  ok(await send());
});
new Promise(async ok => {
  queueMicrotask(function () { ok(value); });
  await send();
});`);
  assert.deepEqual(found.map((item) => item.line), [12]);
  assert.match(found[0]?.message ?? "", /send\(\)/);
});

test("the first exposed await wins even with later calls and a separate transaction callback", () => {
  const found = warnings(`new Promise(async (ok, fail) => {
  const done = (err: Error) => err ? fail(err) : ok();
  if (fresh) {
    const pool = await (replica ? getReplica() : getPrimary());
    pool.begin(done);
  } else {
    await save();
    ok();
  }
});`);
  assert.deepEqual(found.map((item) => item.line), [4]);
  assert.match(found[0]?.message ?? "", /getReplica\(\).*getPrimary\(\)/);
});

test("a settled branch leaves the alternative exposed and nested arguments keep evaluation order", () => {
  const found = warnings(`new Promise(async (ok) => {
  if (cached) { ok(cache); await log(); }
  else ok(await parse(await load()));
});
new Promise(async () => await run());`);
  assert.deepEqual(found.map((item) => item.line), [3, 5]);
  assert.match(found[0]?.message ?? "", /load\(\)/);
});

test("a rejection handler cannot catch an await evaluated before it is attached", () => {
  const found = warnings(`new Promise(async (ok, fail) => ok(await parse(await load()).catch(fail)));
new Promise(async (ok, fail) => parse(await read()).then(ok, fail));`);
  assert.deepEqual(found.map((item) => item.line), [1, 2]);
  assert.match(found[0]?.message ?? "", /load\(\)/);
  assert.match(found[1]?.message ?? "", /read\(\)/);
});

test("guards, prior settlement, escaped callbacks and uncertain control flow stay quiet", () => {
  for (const body of [
    "try { ok(await connect()); } catch (err) { fail(err); }",
    "ok(await load().catch(fail));",
    "fail(error); await retry();",
    "await ok(value);",
    "if (ready) ok(value); await refresh();",
    "register(ok, fail); await refresh();",
    "setTimeout(expire, 5000); await send(); function expire() { fail(timeout); }",
    "done(); await send(); function done() { finish(); } function finish() { ok(); }",
    "done(); await send(); function finish() { ok(); } function done() { finish(); }",
    "const done = () => ok(value); done(); await send();",
    "await 0; ok(value);",
    "const later = async () => ok(await read());",
    "return; await neverReached();",
    "for (const job of jobs) await job();",
  ]) {
    assert.deepEqual(warnings(`new Promise(async (ok, fail) => { ${body} });`), [], body);
  }
});

test("only the global constructor and an inline async executor qualify", () => {
  const check = "new Promise(async resolve => resolve(await read()));";
  for (const source of [
    `import Promise from "other"; ${check}`,
    `const { Promise } = runtime; ${check}`,
    `function use(Promise: Factory) { ${check} }`,
    `function use() { ${check} if (test) { var Promise = Local; } }`,
    "new ns.Promise(async resolve => resolve(await read()));",
    "const Task = Promise; new Task(async () => await read());",
    "new Promise(wrap(async () => await read()));",
    "new Promise(async function* () { await read(); });",
    "const executor = async () => await read(); new Promise(executor);",
  ]) {
    assert.deepEqual(warnings(source), [], source);
  }
  assert.deepEqual(warnings(`{ const Promise = Local; ${check} }\n${check}`).map((item) => item.line), [2]);
});
