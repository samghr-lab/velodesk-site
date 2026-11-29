/* D2.10 option C guard [source-proven]: production code reaches devices.issueRunChallenge / devices.verifyResult ONLY through lib/authority/run-start.mjs. */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

const ROOT = path.resolve(import.meta.dirname, ".."), ALLOWED = new Set(["lib/identity/device.mjs", "lib/authority/run-start.mjs"]);
const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => e.isDirectory() ? (e.name === "node_modules" ? [] : walk(path.join(d, e.name))) : [path.join(d, e.name)]);
const prod = ["lib", "netlify", "api", "tools", "public"].filter((d) => fs.existsSync(path.join(ROOT, d))).flatMap((d) => walk(path.join(ROOT, d))).filter((f) => /\.(m?js|cjs|ts)$/.test(f));

test("RS-G1 only run-start.mjs (and the registry that defines them) mention issueRunChallenge / verifyResult in production code", () => {
  assert.ok(prod.length > 20, "non-vacuity: production files scanned");
  const offenders = prod.filter((f) => !ALLOWED.has(path.relative(ROOT, f).split(path.sep).join("/"))).filter((f) => /\b(issueRunChallenge|verifyResult)\b/.test(fs.readFileSync(f, "utf8")));
  assert.deepEqual(offenders.map((f) => path.relative(ROOT, f)), []);
});
test("RS-G2 run-start.mjs really is the caller (non-vacuity of the allow-list)", () => {
  const src = fs.readFileSync(path.join(ROOT, "lib/authority/run-start.mjs"), "utf8");
  assert.match(src, /devices\.issueRunChallenge\(/); assert.match(src, /devices\.verifyResult\(/);
});
test("RS-G3 nothing else calls challenges.issue directly outside the challenge service and the registry", () => {
  const offenders = prod.filter((f) => !["lib/integrity/signed-result.mjs", "lib/identity/device.mjs"].includes(path.relative(ROOT, f).split(path.sep).join("/"))).filter((f) => /challenges?\.issue\(/.test(fs.readFileSync(f, "utf8")));
  assert.deepEqual(offenders.map((f) => path.relative(ROOT, f)), []);
});
