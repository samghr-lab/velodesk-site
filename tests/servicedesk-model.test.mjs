/* Direct tests for the Service Desk model: expectedRun / checkRun (does a run snapshot match what VeloDesk asked for?), validateParams, the parsers'
   refusal of off-spec answers, and the import structure of the Part 1 modules. Nothing here issues or checks an Agent permit. */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { expectedRun, checkRun, validateParams, parseRun, APPROVAL_WINDOW_MS } from "../lib/business/servicedesk-model.mjs";
import { REGISTRY, decideRoute } from "../lib/business/fix-registry.mjs";
import { approvalWindowMs } from "../lib/limits/approval-window.mjs";

const P = { email: "jdoe@corp.local", verified: "verified_by_phone" };
const NAMES = ["Health check", "State verification", "Execution", "Post-check"];
const steps = (s) => NAMES.map((name, i) => ({ n: i + 1, name, status: s[i], detail: "x" }));
const run = (o = {}) => ({ id: 3, missionId: 1, missionName: "Password Reset", tier: 3, status: "awaiting_approval", steps: steps(["pass", "pass", "pending", "pending"]), params: P, plan: "p", ticketId: 7, dryRun: false, createdAt: "2026-11-11 10:00:00", finishedAt: null, minutesSaved: 10, ...o });
const exp = expectedRun({ fixId: "sd.password_reset", ticketId: 7, params: P });
const NOW = Date.parse("2026-11-11T10:30:00Z");

/* ---------- expectedRun ---------- */
test("expectedRun: a route for a routable fix, null for everything the registry refuses", () => {
  assert.deepEqual(Object.keys(exp).sort(), ["fixId", "missionId", "paramsKey", "ticketId", "tier"]); assert.equal(exp.missionId, 1); assert.equal(exp.tier, 3);
  for (const id of ["dns", "sd.mfa_reset", "sd.account_unlock", "sd.dns_flush", "nope", undefined, null, {}]) assert.equal(expectedRun({ fixId: id, ticketId: 1, params: {} }), null, String(id));
  assert.equal(expectedRun({ fixId: "sd.m365_endpoint_ping", ticketId: 1, params: {} }).tier, 1);
});
test("expectedRun: parameter order does not matter, content does", () => {
  const a = expectedRun({ fixId: "sd.password_reset", ticketId: 7, params: P }), b = expectedRun({ fixId: "sd.password_reset", ticketId: 7, params: { verified: P.verified, email: P.email } });
  assert.equal(a.paramsKey, b.paramsKey); assert.notEqual(a.paramsKey, expectedRun({ fixId: "sd.password_reset", ticketId: 7, params: { ...P, email: "x@corp.local" } }).paramsKey);
  assert.doesNotThrow(() => expectedRun({ fixId: "sd.m365_endpoint_ping", ticketId: 1, params: null }));
});

/* ---------- checkRun: invalid input ---------- */
test("checkRun: bad inputs fail closed and never throw", () => {
  for (const [s, e] of [[null, exp], [run(), null], [undefined, undefined], ["x", exp], [run(), "x"], [[], exp], [run(), []]]) { let r; assert.doesNotThrow(() => { r = checkRun(s, e); }); assert.equal(r.ok, false); assert.equal(r.error, "invalid_input"); }
  assert.equal(checkRun(run(), { ...exp, fixId: "dns" }).error, "route_denied");
  assert.equal(checkRun(run(), { ...exp, fixId: "nope" }).error, "route_denied");
});

/* ---------- checkRun: a snapshot that does not match the request ---------- */
test("checkRun: mission, ticket, tier and params drift are each refused with their own error", () => {
  assert.equal(checkRun(run({ missionId: 2 }), exp, { now: NOW }).error, "mission_changed"); assert.equal(checkRun(run({ ticketId: 8 }), exp, { now: NOW }).error, "ticket_changed");
  assert.equal(checkRun(run({ ticketId: null }), exp, { now: NOW }).error, "ticket_changed"); assert.equal(checkRun(run({ tier: 1 }), exp, { now: NOW }).error, "tier_changed");
  assert.equal(checkRun(run({ tier: 3 }), { ...exp, tier: 1 }, { now: NOW }).error, "tier_changed", "an expectation whose tier disagrees with the registry is refused too");
  for (const bad of [{ ...P, email: "x@corp.local" }, { email: P.email }, { ...P, extra: "1" }, {}]) assert.equal(checkRun(run({ params: bad }), exp, { now: NOW }).error, "params_changed");
});

/* ---------- checkRun: every status ---------- */
test("checkRun: awaiting_approval -> pending_approval, nothing ran, approval facts are unverifiable (never 'ok')", () => {
  const r = checkRun(run(), exp, { now: NOW }); assert.equal(r.ok, true); assert.equal(r.action, "pending_approval"); assert.equal(r.ran, false); assert.equal(r.verification, null);
  assert.deepEqual(r.approval, { enforcedBy: "service_desk", requesterIsNotApprover: "unverifiable", approverRole: "unverifiable", expiry: "not_enforced", requiredRole: "lead" });
  assert.deepEqual(r.issues, []); assert.equal(r.compliance, "n/a");
});
test("checkRun: running -> in_progress; nothing is claimed about verification", () => {
  const r = checkRun(run({ status: "running", steps: steps(["pass", "running", "pending", "pending"]) }), exp, { now: NOW });
  assert.equal(r.ok, true); assert.equal(r.action, "in_progress"); assert.equal(r.ran, false); assert.equal(r.verification, null);
});
test("checkRun: rejected -> denied, nothing ran, no compliance issue is raised", () => {
  const r = checkRun(run({ status: "rejected", steps: steps(["pass", "pass", "skipped", "skipped"]) }), exp, { now: NOW });
  assert.equal(r.action, "denied"); assert.equal(r.ran, false); assert.deepEqual(r.issues, []); assert.equal(r.compliance, "n/a");
});
test("checkRun: completed sensitive run -> ran + verified from the post-check, but approver identity AND role stay unverifiable", () => {
  const r = checkRun(run({ status: "completed", steps: steps(["pass", "pass", "pass", "pass"]), finishedAt: "2026-11-11 10:05:00" }), exp, { now: NOW });
  assert.equal(r.ran, true); assert.equal(r.verification, "verified"); assert.equal(r.action, "run_reported"); assert.equal(r.compliance, "unverifiable");
  assert.deepEqual([...r.issues].sort(), ["approver_identity_not_reported_by_service_desk", "sensitive_run_approver_role_unverifiable"]);
});
test("checkRun: completed but the post-check did not pass -> cannot_verify, never verified", () => {
  for (const last of ["skipped", "pending", "fail", "running"]) assert.equal(checkRun(run({ status: "completed", steps: steps(["pass", "pass", "pass", last]) }), exp, { now: NOW }).verification, "cannot_verify", last);
});

/* ---------- checkRun: the failed branch ---------- */
test("checkRun failed: the failing step decides whether anything ran (health/state = nothing ran; execution/post-check = something ran, not verified)", () => {
  const f = (s) => checkRun(run({ status: "failed", steps: steps(s) }), exp, { now: NOW });
  const at0 = f(["fail", "skipped", "skipped", "skipped"]), at1 = f(["pass", "fail", "skipped", "skipped"]), at2 = f(["pass", "pass", "fail", "skipped"]), at3 = f(["pass", "pass", "pass", "fail"]);
  for (const r of [at0, at1]) { assert.equal(r.ok, true); assert.equal(r.ran, false); assert.equal(r.verification, null); assert.equal(r.action, "run_reported"); }
  for (const r of [at2, at3]) { assert.equal(r.ok, true); assert.equal(r.ran, true); assert.equal(r.verification, "not_verified"); assert.equal(r.action, "run_reported"); }
});
test("checkRun failed: a failed run with no failed step is an inconsistent answer and is refused", () => {
  for (const s of [["pass", "pass", "pass", "pass"], ["pass", "pass", "pending", "pending"], ["pass", "pass", "skipped", "skipped"]]) assert.equal(checkRun(run({ status: "failed", steps: steps(s) }), exp, { now: NOW }).error, "failed_without_failed_step", s.join());
});
test("checkRun failed: the FIRST failing step is the one that counts", () => {
  const r = checkRun(run({ status: "failed", steps: steps(["pass", "fail", "fail", "skipped"]) }), exp, { now: NOW }); assert.equal(r.ran, false);
});
test("checkRun failed: a failed automatic run (tier 1) carries no approval compliance fields", () => {
  const e = expectedRun({ fixId: "sd.m365_endpoint_ping", ticketId: 7, params: {} });
  const r = checkRun(run({ missionId: 18, tier: 1, params: {}, status: "failed", steps: steps(["pass", "pass", "fail", "skipped"]) }), e, { now: NOW });
  assert.equal(r.ran, true); assert.equal(r.compliance, "n/a"); assert.deepEqual(r.issues, []);
});

/* ---------- checkRun: automatic runs ---------- */
test("checkRun: an automatic run found waiting for approval is an error; a completed one is verified with no compliance issue", () => {
  const e = expectedRun({ fixId: "sd.m365_endpoint_ping", ticketId: 7, params: {} }), base = { missionId: 18, tier: 1, params: {} };
  assert.equal(checkRun(run(base), e, { now: NOW }).error, "automatic_run_waiting_for_approval");
  const ok = checkRun(run({ ...base, status: "completed", steps: steps(["pass", "pass", "pass", "pass"]) }), e, { now: NOW });
  assert.equal(ok.compliance, "n/a"); assert.equal(ok.verification, "verified"); assert.deepEqual(ok.issues, []);
});

/* ---------- APPROVAL_WINDOW_MS is advisory ---------- */
test("the approval window is ADVISORY (owner decision 2026-11-21: sensitive 2 h, normal 24 h; this fixture is a sensitive fix): exceeded is flagged with a name that says it is not enforced, and the answer is never 'approval expired'", () => {
  assert.equal(APPROVAL_WINDOW_MS, 24 * 60 * 60 * 1000, "the compatibility constant is the normal-class window");
  const W = approvalWindowMs(decideRoute(exp.fixId).sensitivity); assert.equal(decideRoute(exp.fixId).sensitivity, "high"); assert.equal(W, 2 * 60 * 60 * 1000);
  const T0 = Date.parse("2026-11-11T10:00:00Z"), r = checkRun(run(), exp, { now: T0 + W + 1 }); assert.equal(r.ok, true); assert.equal(r.stale, true); assert.ok(r.issues.includes("approval_window_exceeded_not_enforced_by_service_desk"));
  assert.equal(r.approval.expiry, "not_enforced"); assert.ok(!r.issues.some((i) => /^approval_expired/.test(i)));
  assert.equal(checkRun(run(), exp, { now: T0 + W }).stale, undefined, "exactly at the window nothing is flagged; one millisecond later it is");
  assert.equal(checkRun(run(), exp, { now: T0 + W + 1 }).action, "pending_approval", "the Service Desk would still approve it: VeloDesk does not turn the advisory into a block");
  assert.equal(checkRun(run({ createdAt: "garbage" }), exp, { now: NOW }).error, "time_unknown"); assert.equal(checkRun(run(), exp, { now: "nonsense" }).error, "time_unknown");
  assert.equal(checkRun(run(), exp, { now: Date.parse("2026-11-11T10:00:00Z") }).stale, undefined);
});
test("the source never claims expiry is enforced", () => {
  const s = readFileSync(new URL("../lib/business/servicedesk-model.mjs", import.meta.url), "utf8");
  assert.match(s, /NOT enforced by the Service Desk today: advisory only/); assert.ok(!/expiry:\s*"enforced"|approval_expired|expiresAt/.test(s));
});

/* ---------- validateParams ---------- */
test("validateParams mirrors the Service Desk and is fail-closed", () => {
  assert.equal(validateParams("sd.password_reset", P).ok, true);
  assert.equal(validateParams("sd.password_reset", { ...P, email: "  jdoe@corp.local " }).params.email, "jdoe@corp.local");
  for (const bad of [{}, { email: P.email }, { ...P, x: "1" }, { ...P, email: "nope" }, { ...P, verified: "trust me" }, { ...P, email: "" }, { ...P, email: 5 }, null, "x", []]) assert.equal(validateParams("sd.password_reset", bad).ok, false);
  assert.equal(validateParams("sd.m365_endpoint_ping", {}).ok, true); assert.equal(validateParams("sd.m365_endpoint_ping", { a: "b" }).ok, false);
  for (const id of ["sd.mfa_reset", "dns", "nope", undefined]) assert.equal(validateParams(id, { email: "a@b.co" }).error, "route_denied");
});

/* ---------- parsers refuse off-spec answers ---------- */
test("parseRun: a secret, unknown shapes and off-spec fields are refused; the output is a fresh object", () => {
  const raw = { run: { id: 1, mission_id: 1, mission_name: "Password Reset", tier: 3, status: "completed", steps: steps(["pass", "pass", "pass", "pass"]), params: P, plan: "p", ticket_id: 7, dry_run: false, created_at: "2026-11-11 10:00:00", finished_at: null, minutes_saved: 10 } };
  const ok = parseRun(raw); assert.equal(ok.ok, true); assert.notEqual(ok.run.steps, raw.run.steps); assert.notEqual(ok.run.params, raw.run.params);
  assert.equal(parseRun({ run: { ...raw.run, secret: { value: "x" } } }).ok, false);
  const R = raw.run, st = (i, o) => R.steps.map((s, k) => (k === i ? { ...s, ...o } : s));
  for (const bad of [null, {}, { run: null }, { run: { ...R, status: "weird" } }, { run: { ...R, steps: [] } }, { run: { ...R, id: "1" } }, { run: { ...R, steps: st(2, { status: "ok" }) } }, { run: { ...R, steps: st(1, { n: 5 }) } }, { run: { ...R, params: [] } }, { run: { ...R, tier: 2 } }])
    assert.equal(parseRun(bad).ok, false, JSON.stringify(bad).slice(0, 80));
});

/* ---------- import structure ---------- */
const dir = new URL("../lib/business/", import.meta.url);
const strip = (s) => s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
const localImports = (f) => [...strip(readFileSync(new URL(f, dir), "utf8")).matchAll(/(?:from|import)\s*\(?\s*["'](\.\/[^"']+)["']/g)].map((m) => m[1].replace("./", ""));
const modules = readdirSync(dir).filter((f) => f.endsWith(".mjs"));
test("no import cycle exists among lib/business modules (full DFS, not just the pair that was fixed)", () => {
  const graph = Object.fromEntries(modules.map((f) => [f, localImports(f)])); const state = {}; const stack = [];
  const visit = (f) => { if (state[f] === 2) return; assert.notEqual(state[f], 1, "import cycle: " + [...stack, f].join(" -> ")); state[f] = 1; stack.push(f); for (const g of graph[f]) visit(g); stack.pop(); state[f] = 2; };
  for (const f of modules) visit(f);
});
test("every relative import in lib/business resolves to a file that exists", () => { for (const f of modules) for (const i of localImports(f)) assert.ok(modules.includes(i), f + " imports missing " + i); });
test("dependency direction: fix-registry is a leaf and does not import the model; the model imports the registry", () => {
  assert.deepEqual(localImports("fix-registry.mjs"), []); assert.ok(localImports("servicedesk-model.mjs").includes("fix-registry.mjs")); assert.ok(!localImports("fix-registry.mjs").includes("servicedesk-model.mjs"));
});
test("the Service Desk modules never import policy.mjs, lifecycle.mjs or the Agent permit contract, and none of the removed interfaces exist here", () => {
  for (const f of ["servicedesk-model.mjs", "fix-registry.mjs", "servicedesk-adapter.mjs"]) {
    const s = strip(readFileSync(new URL(f, dir), "utf8")); assert.ok(!localImports(f).some((i) => /policy|lifecycle|permit|server-run-policy/.test(i)), f);
    assert.ok(!/authorizeRun|consumeApproval|appendAudit|createSubmitter|requestFixApproval|getApproval|markSpent|issuePermit|issueApproval/.test(s), f + " mentions a Part 2 interface");
  }
  assert.ok(!modules.includes("server-run-policy.mjs"), "the removed module did not come back"); // agent-permit-contract.mjs exists since Part 2, in the separate Agent track (see agent-separation.test.mjs)
});
test("registry sanity still holds after moving validateParams", () => { assert.ok(Object.keys(REGISTRY).length > 0); assert.equal(decideRoute("sd.password_reset").allowed, true); });
