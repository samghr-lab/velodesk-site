/* Phase 2: result states. Schema /4 (unified statuses) + backward compatibility with /1 /2 /3. Evidence: [simulated] (pure code, in-memory store, Node crypto as the device). Not Windows.
   Owner conditions (2026-11-30): (1) a legacy "completed" is NEVER success; (2) the signature is verified BEFORE any conversion; (3) original AND unified status are both kept;
   (4) new results are /4 only; (5) backward-compat tests + tests that stop unproven success (this file); (6) v2 support is not removed. */
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import { SCHEMA_V3, assessResult } from "../lib/fix/result-v3.mjs";
import { SCHEMA_V4, STATUSES, LEGACY_MAP, REQUIRED_CHECKS, REQUIRED_SERVICES, CHECKS, assessResult4, shapeProblems, unifyResult, judgeCheck } from "../lib/fix/result-v4.mjs";
import { parseAgentPaste } from "../lib/fix/agent-result.mjs";
import { IDS, byId } from "../lib/fix/catalog.mjs";
import { canonicalJson, verifyBytes } from "../lib/integrity/manifest.mjs";
import { createMemoryStore } from "../lib/store/cas-store.mjs";
import { signResult, newDeviceKey, createChallengeService, verifySignedResult, RESULT_SCHEMA_V2, RESULT_SCHEMA_V4 } from "../lib/integrity/signed-result.mjs";
import { world, T, req, newRunId } from "./helpers/attack-world.mjs";
import { createRunStart } from "../lib/authority/run-start.mjs";

const T0 = 1_800_000_000_000, ISO = new Date(T0).toISOString();
const ID = { deviceId: "dv_" + "a".repeat(32), runId: "rn_" + "b".repeat(32) };
const OKV = { ok: true, deviceId: ID.deviceId, runId: ID.runId };
const base4 = (o = {}) => ({ schema: SCHEMA_V4, mode: "sfc", status: "inconclusive", adminRun: true, command: byId.sfc.cmd, changesApplied: true, steps: [{ tool: "sfc", exitCode: 0 }], restorePoint: { status: "created", at: T0 }, services: [], verification: [], after: [], ...o });
const slow4 = (o = {}) => base4({ mode: "slow", adminRun: false, command: byId.slow.cmd, steps: [{ tool: "powershell", exitCode: 0 }], status: "success", verification: [{ check: "temp_cleanup", before: 12, after: 0 }], ...o });
const v3 = (o = {}) => ({ schema: SCHEMA_V3, mode: "sfc", outcome: "completed", adminRun: true, command: byId.sfc.cmd, changesApplied: true, steps: [{ tool: "sfc", exitCode: 0 }], restorePoint: { status: "created", at: T0 }, services: [], after: [], ...o });
const v2 = (o = {}) => ({ schema: RESULT_SCHEMA_V2, mode: "dns", outcome: "completed", adminRun: false, command: byId.dns.cmd, after: ["ok"], ...o });
const withId = (r) => ({ ...r, ...ID, nonce: crypto.randomBytes(32).toString("base64url"), issuedAt: ISO });

test("RV4-01 the legacy table is the whole policy: NO legacy outcome maps to success, and `completed` is inconclusive", () => {
  assert.equal(LEGACY_MAP.completed.status, "inconclusive");
  for (const [k, m] of Object.entries(LEGACY_MAP)) { assert.notEqual(m.status, "success", k); assert.ok(STATUSES.includes(m.status), k); }
  assert.deepEqual(Object.keys(LEGACY_MAP).sort(), ["blocked_restore_point", "cancelled", "completed", "error", "interrupted", "needs_admin", "needs_reboot"]);
  assert.ok(Object.isFrozen(LEGACY_MAP));
  const expect = { completed: "inconclusive", needs_reboot: "inconclusive", error: "failed", interrupted: "interrupted", cancelled: "cancelled", needs_admin: "blocked", blocked_restore_point: "blocked" };
  for (const [o, st] of Object.entries(expect)) {
    const raw = withId(v3({ outcome: o, ...(o === "blocked_restore_point" ? { steps: [], changesApplied: false, restorePoint: { status: "failed" } } : {}), ...(o === "needs_admin" || o === "cancelled" ? { steps: [], changesApplied: false, restorePoint: { status: "not_attempted" } } : {}), ...(o === "needs_reboot" ? { steps: [{ tool: "dism", exitCode: 3010 }] } : {}), ...(o === "error" ? { steps: [{ tool: "sfc", exitCode: 1 }] } : {}), ...(o === "interrupted" ? { steps: [{ tool: "sfc", exitCode: 0 }] } : {}) }));
    const u = unifyResult(raw, OKV); assert.equal(u.unifiedStatus, st, o + " " + JSON.stringify(u)); assert.equal(u.originalStatus, o); assert.equal(u.originalSchema, SCHEMA_V3); assert.equal(u.proven, false, o);
  }
});
test("RV4-02 a legacy `completed` that LOOKS perfect (clean steps, restore point, services back) is still inconclusive in /2 and /3: no proof field exists in those schemas", () => {
  const perfect3 = withId(v3({ steps: [{ tool: "sfc", exitCode: 0 }], restorePoint: { status: "created", at: T0 }, services: [], after: ["Exit class sfc: ok", "DNS resolve ok: true"] }));
  assert.equal(assessResult(perfect3).status, "completed", "the legacy contract itself calls it completed");
  const u3 = unifyResult(perfect3, OKV); assert.equal(u3.unifiedStatus, "inconclusive"); assert.equal(u3.proven, false); assert.deepEqual(u3.reasons, ["legacy_completed_without_verification"]);
  const u2 = unifyResult(withId(v2()), OKV); assert.equal(u2.unifiedStatus, "inconclusive"); assert.equal(u2.originalSchema, RESULT_SCHEMA_V2); assert.equal(u2.originalStatus, "completed");
  /* a legacy result cannot smuggle a /4-style proof either: extra fields are ignored for the verdict */
  const smuggle = unifyResult(withId({ ...v3(), status: "success", verification: [{ check: "temp_cleanup", before: 9, after: 0 }] }), OKV); assert.notEqual(smuggle.unifiedStatus, "success"); assert.equal(smuggle.proven, false); assert.deepEqual(smuggle.reasons, ["invalid_shape"]);
  for (const o of ["completed", "error", "needs_reboot"]) assert.notEqual(unifyResult(withId(v3({ outcome: o })), OKV).unifiedStatus, "success");
});
test("RV4-03 the signature comes first: without a successful verification for THIS result nothing is believed (inconclusive, authenticated:false)", () => {
  const claim = withId(slow4()); assert.equal(assessResult4(claim).status, "success", "control: the content alone would say success");
  const none = unifyResult(claim, undefined), bad = unifyResult(claim, { ok: false, reason: "bad_signature" }), str = unifyResult(claim, { ok: "true", deviceId: ID.deviceId, runId: ID.runId }), other = unifyResult(claim, { ok: true, deviceId: "dv_" + "c".repeat(32), runId: ID.runId }), otherRun = unifyResult(claim, { ok: true, deviceId: ID.deviceId, runId: "rn_" + "d".repeat(32) });
  for (const [n, u] of Object.entries({ none, bad, str, other, otherRun })) { assert.equal(u.unifiedStatus, "inconclusive", n); assert.equal(u.authenticated, false, n); assert.equal(u.proven, false, n); assert.deepEqual(u.reasons, ["signature_not_verified"], n); }
  assert.equal(unifyResult(withId(v3({ outcome: "error" })), undefined).unifiedStatus, "inconclusive", "an unverified claim of error is not believed either");
  const unsigned = unifyResult({ schema: "velodesk-agent-result/1", mode: "dns", outcome: "completed" }, OKV); assert.equal(unsigned.authenticated, false); assert.equal(unsigned.unifiedStatus, "inconclusive"); assert.deepEqual(unsigned.reasons, ["unsigned_legacy"]);
  for (const junk of [null, undefined, 5, "x", [], [1]]) { const u = unifyResult(junk, OKV); assert.equal(u.unifiedStatus, "inconclusive"); assert.equal(u.authenticated, false); }
  assert.equal(unifyResult(withId({ schema: "velodesk-agent-result/9", status: "success" }), OKV).authenticated, false, "an unknown schema is never authenticated, even with matching identifiers");
});
test("RV4-04 original and unified status are both kept; the input is never modified, so its signature still verifies afterwards", async () => {
  const key = newDeviceKey(), store = createMemoryStore(), challenges = createChallengeService({ store, now: () => T0 });
  for (const [mk, fixId] of [[(n) => signResult({ ...v3(), ...ID, nonce: n, issuedAt: ISO }, key.privateKeyPem), "sfc"], [(n) => signResult({ ...slow4(), ...ID, nonce: n, issuedAt: ISO }, key.privateKeyPem), "slow"], [(n) => signResult({ ...v2(), ...ID, nonce: n, issuedAt: ISO }, key.privateKeyPem), "dns"]]) {
    const nonce = (await challenges.issue({ deviceId: ID.deviceId, runId: ID.runId, fixId })).nonce, signed = mk(nonce), before = JSON.stringify(signed), sigBefore = signed.sig;
    const v = await verifySignedResult(signed, { devicePublicKeyPem: key.publicKeyPem, challenges, expect: { ...ID, fixId } }); assert.equal(v.ok, true, fixId + JSON.stringify(v));
    const u = unifyResult(signed, v);
    assert.equal(JSON.stringify(signed), before, "the received object was not touched"); assert.equal(signed.sig, sigBefore);
    assert.equal(u.originalStatus, signed.status ?? signed.outcome, "the status as the device signed it"); assert.ok(STATUSES.includes(u.unifiedStatus)); assert.ok("originalStatus" in u && "unifiedStatus" in u);
    assert.ok(Object.isFrozen(u) && Object.isFrozen(u.reasons), "the unified view cannot be edited by a consumer");
    const { sig, ...body } = signed; assert.equal(verifyBytes(canonicalJson(body), sig, key.publicKeyPem), true, "the ORIGINAL signature still verifies the ORIGINAL bytes after unification");
  }
});
test("RV4-05 /4 success is impossible without measured verification: every fix, every claim", () => {
  for (const fx of IDS) {
    const clean = base4({ mode: fx, command: byId[fx].cmd, adminRun: byId[fx].admin, restorePoint: { status: "created", at: T0 }, steps: [{ tool: fx === "sfc" ? "sfc" : fx === "dns" ? "ipconfig" : "powershell", exitCode: 0 }] });
    const claimSuccess = assessResult4({ ...clean, status: "success" });
    assert.equal(claimSuccess.status, "failed", fx + ": success claimed without any measurement is refused"); // overstated
    assert.ok(claimSuccess.problems.includes("status_overstated"), fx); assert.equal(claimSuccess.ok, false); assert.equal(claimSuccess.proven, false);
    const honest = assessResult4({ ...clean, status: "inconclusive" }); assert.equal(honest.ok, true, fx + JSON.stringify(honest)); assert.equal(honest.status, "inconclusive"); assert.equal(honest.proven, false);
    if (fx === "sfc") { assert.equal(REQUIRED_CHECKS[fx], undefined, fx); assert.equal(REQUIRED_SERVICES[fx], undefined, fx); } // sfc has no verification: it can never be success
  }
  assert.deepEqual(Object.keys(REQUIRED_CHECKS).sort(), ["dns", "explorer", "network", "printer", "slow"]); assert.deepEqual(Object.keys(REQUIRED_SERVICES).sort(), ["audio", "printer", "update"]);
  assert.equal(assessResult4(slow4()).status, "success"); assert.equal(assessResult4(slow4()).proven, true);
});
test("RV4-06 the verdict is never the device's to give: verification entries carry measurements only, malformed ones are refused", () => {
  const bad = [
    { check: "temp_cleanup", before: 12, after: 0, result: "pass" }, { check: "temp_cleanup", before: 12, after: 0, ok: true }, { check: "temp_cleanup", before: 12 }, { check: "temp_cleanup", before: -1, after: 0 }, { check: "temp_cleanup", before: 1.5, after: 0 },
    { check: "temp_cleanup", before: "12", after: 0 }, { check: "temp_cleanup", before: 12, after: NaN }, { check: "temp_cleanup", before: 1e12, after: 0 }, { check: "dns_resolve", before: 1, after: 1 }, { check: "__proto__", before: 1, after: 1 }, { check: "constructor", before: 1, after: 1 }, null, "x", [], 7,
  ];
  for (const v of bad) assert.ok(shapeProblems(slow4({ verification: [v] })).some((p) => p.startsWith("bad_verification")), JSON.stringify(v));
  assert.ok(shapeProblems(slow4({ verification: [{ check: "temp_cleanup", before: 1, after: 0 }, { check: "temp_cleanup", before: 5, after: 0 }] })).includes("duplicate_verification"));
  assert.ok(shapeProblems(base4({ verification: [{ check: "temp_cleanup", before: 1, after: 0 }] })).some((p) => p.startsWith("bad_verification")), "a check is only valid for the fixes it belongs to");
  assert.ok(shapeProblems(slow4({ verification: "pass" })).includes("bad_verification")); assert.ok(shapeProblems({ ...slow4(), verification: undefined }).includes("bad_verification"), "the field is required in /4");
  assert.ok(shapeProblems(slow4({ verification: Array(11).fill({ check: "temp_cleanup", before: 1, after: 0 }) })).includes("bad_verification"));
  assert.deepEqual(judgeCheck({ check: "temp_cleanup", before: 12, after: 12 }), { pass: false, progress: false }); assert.deepEqual(judgeCheck({ check: "temp_cleanup", before: 0, after: 0 }), { pass: true, progress: false });
  assert.deepEqual(judgeCheck({ check: "temp_cleanup", before: 12, after: 3 }), { pass: true, progress: true }); assert.deepEqual(judgeCheck({ check: "nope" }), { pass: false, progress: false }); assert.deepEqual(judgeCheck(null), { pass: false, progress: false });
  assert.deepEqual(Object.keys(CHECKS).sort(), ["dns_resolve", "net_gateway", "net_web", "process_state", "spool_files", "temp_cleanup"]);
});
test("RV4-07 slow: the partial-delete case. (step result x measured TEMP count) -> status, computed by the server from the numbers", () => {
  const ok = [{ tool: "powershell", exitCode: 0 }], err = [{ tool: "powershell", exitCode: 1 }];
  const rows = [
    [ok, 12, 0, "success"], [ok, 12, 3, "success"], [ok, 0, 0, "success"], [ok, 12, 12, "failed"], [ok, 12, 20, "failed"],
    [err, 12, 3, "partial"], [err, 12, 0, "partial"], [err, 12, 12, "failed"], [err, 0, 0, "failed"], [err, 12, 20, "failed"],
  ];
  for (const [steps, b, a, want] of rows) {
    const r = slow4({ steps, verification: [{ check: "temp_cleanup", before: b, after: a }], status: want }), x = assessResult4(r);
    assert.equal(x.derived, want, JSON.stringify([steps[0].exitCode, b, a])); assert.equal(x.ok, true, JSON.stringify(x)); assert.equal(x.status, want); assert.equal(x.proven, want === "success");
  }
  assert.equal(assessResult4(slow4({ steps: ok, verification: [], status: "inconclusive" })).derived, "inconclusive", "unmeasurable: inconclusive, never success");
  assert.equal(assessResult4(slow4({ steps: err, verification: [], status: "failed" })).derived, "failed", "errors and no measurement: failed, not partial");
  /* partial only for a fix whose work is divisible, and only when every failed step is a PowerShell cmdlet step */
  assert.equal(assessResult4(slow4({ steps: [{ tool: "sfc", exitCode: 1 }], verification: [{ check: "temp_cleanup", before: 12, after: 3 }], status: "failed" })).derived, "failed");
  assert.equal(assessResult4(slow4({ steps: [{ tool: "powershell", exitCode: 1 }, { tool: "sfc", exitCode: 1 }], verification: [{ check: "temp_cleanup", before: 12, after: 3 }], status: "failed" })).derived, "failed");
  const printer = base4({ mode: "printer", command: byId.printer.cmd, steps: [{ tool: "powershell", exitCode: 1 }], services: [{ name: "Spooler", originalState: "running", finalState: "running", restartAttempted: true }], status: "failed" });
  assert.equal(assessResult4(printer).derived, "failed", "printer is not partial-capable");
  assert.equal(assessResult4({ ...slow4({ steps: ok, verification: [{ check: "temp_cleanup", before: 12, after: 0 }] }), steps: [{ tool: "dism", exitCode: 3010 }], status: "inconclusive" }).derived, "inconclusive", "a pending restart is never success");
});
test("RV4-08 a claim can be equal or worse than the evidence, never rosier; an inconsistent result is never a success", () => {
  const partialEvidence = { steps: [{ tool: "powershell", exitCode: 1 }], verification: [{ check: "temp_cleanup", before: 12, after: 3 }] };
  const over = assessResult4(slow4({ ...partialEvidence, status: "success" })); assert.equal(over.ok, false); assert.ok(over.problems.includes("status_overstated")); assert.equal(over.status, "failed"); assert.equal(over.derived, "partial");
  const worse = assessResult4(slow4({ ...partialEvidence, status: "failed" })); assert.equal(worse.ok, true, "claiming worse than the evidence is honest enough"); assert.equal(worse.status, "failed");
  const modest = assessResult4(slow4({ status: "inconclusive" })); assert.equal(modest.ok, true); assert.equal(modest.status, "inconclusive", "success evidence but a modest claim: the modest claim stands (never promoted by the server either)"); assert.equal(modest.derived, "success"); assert.equal(modest.proven, false);
  const rank = { success: 0, partial: 1, inconclusive: 2, interrupted: 4, failed: 5 };
  for (const claim of ["success", "partial", "inconclusive", "interrupted", "failed"]) for (const ev of [slow4({ verification: [{ check: "temp_cleanup", before: 12, after: 12 }] }), slow4({ ...partialEvidence }), slow4({ verification: [] })]) {
    const x = assessResult4({ ...ev, status: claim }); if (x.status === "success") assert.equal(x.derived, "success", "success only when the evidence says success"); if (x.derived && rank[x.status] !== undefined) assert.ok(rank[x.status] >= rank[x.derived] || x.status === "failed");
  }
});
test("RV4-09 stop states: blocked needs a cause, cancelled/blocked mean nothing changed, a blocked-by-restore-point claim needs a real policy stop", () => {
  const stopped = { steps: [], changesApplied: false, verification: [] };
  assert.ok(shapeProblems(base4({ ...stopped, status: "blocked" })).includes("bad_blockedBy"));
  assert.ok(shapeProblems(base4({ ...stopped, status: "blocked", blockedBy: "because" })).includes("bad_blockedBy"));
  assert.ok(shapeProblems(base4({ ...stopped, status: "cancelled", blockedBy: "needs_admin" })).includes("blockedBy_without_blocked"));
  const adm = assessResult4(base4({ ...stopped, status: "blocked", blockedBy: "needs_admin", restorePoint: { status: "not_attempted" } })); assert.equal(adm.ok, true, JSON.stringify(adm)); assert.equal(adm.status, "blocked");
  assert.equal(assessResult4(base4({ ...stopped, status: "cancelled", restorePoint: { status: "not_attempted" } })).ok, true);
  assert.ok(assessResult4(base4({ ...stopped, status: "cancelled", restorePoint: { status: "created", at: T0 } })).problems.includes("restore_point_before_stop"));
  const rp = assessResult4(base4({ ...stopped, status: "blocked", blockedBy: "restore_point", restorePoint: { status: "failed" } })); assert.equal(rp.ok, true); assert.equal(rp.status, "blocked");
  const fake = assessResult4(base4({ ...stopped, status: "blocked", blockedBy: "restore_point", restorePoint: { status: "created", at: T0 } })); assert.ok(fake.problems.includes("blocked_without_cause")); assert.equal(fake.ok, false);
  const changed = assessResult4(base4({ status: "blocked", blockedBy: "restore_point", restorePoint: { status: "failed" } })); assert.ok(changed.problems.includes("changes_without_restore_point"), "it changed things although the policy said stop");
  const svc = assessResult4(base4({ mode: "printer", command: byId.printer.cmd, ...stopped, status: "blocked", blockedBy: "service_state", restorePoint: { status: "created", at: T0 } })); assert.equal(svc.ok, true, JSON.stringify(svc)); assert.equal(svc.status, "blocked");
  assert.ok(assessResult4(base4({ mode: "printer", command: byId.printer.cmd, status: "blocked", blockedBy: "service_state", restorePoint: { status: "created", at: T0 } })).problems.includes("changes_while_blocked"));
  const intr = assessResult4(base4({ status: "interrupted" })); assert.equal(intr.status, "interrupted"); assert.equal(intr.derived, "interrupted"); assert.deepEqual(intr.reasons, ["interrupted"]);
  const intrBad = assessResult4(base4({ mode: "printer", command: byId.printer.cmd, steps: [{ tool: "powershell", exitCode: 0 }], services: [{ name: "Spooler", originalState: "running", finalState: "stopped", restartAttempted: true }], status: "interrupted" })); assert.equal(intrBad.derived, "interrupted", "the Agent mirrors this order: interrupted first");
  const ovr = (o) => base4({ mode: "printer", command: byId.printer.cmd, steps: [{ tool: "powershell", exitCode: 0 }], services: [{ name: "Spooler", originalState: "running", finalState: "running", restartAttempted: true }], restorePoint: { status: "failed", ...o }, status: "inconclusive" });
  assert.ok(assessResult4(ovr({}), { rule: "log_override" }).problems.includes("override_not_logged"), "an override must be visible in the evidence"); assert.equal(assessResult4(ovr({ override: true }), { rule: "log_override" }).ok, true);
  assert.ok(assessResult4(ovr({ override: true }), { rule: "block" }).problems.includes("changes_without_restore_point") || assessResult4(ovr({ override: true }), { rule: "block" }).status === "blocked", "no signed rule: the policy says stop");
  const lie = assessResult4(base4({ ...stopped, status: "success" })); assert.equal(lie.ok, false); assert.notEqual(lie.status, "success", "success with no step at all");
});
test("RV4-10 service guard and exit classes still dominate: a service that did not come back is failed, a failing step is failed, and neither can be partial outside slow", () => {
  const svc = (o) => base4({ mode: "printer", command: byId.printer.cmd, steps: [{ tool: "powershell", exitCode: 0 }], services: [{ name: "Spooler", originalState: "running", finalState: "running", restartAttempted: true, ...o }], status: "inconclusive" });
  assert.equal(assessResult4(svc({})).status, "inconclusive"); assert.equal(assessResult4(svc({ finalState: "stopped" })).derived, "failed"); assert.equal(assessResult4(svc({ originalState: "stopped", finalState: "stopped" })).derived, "failed");
  assert.equal(assessResult4(svc({ originalState: "stopped", finalState: "running" })).derived, "inconclusive", "F1: the fix's own Start-Service is legitimate");
  /* a service failure on slow cannot be hidden behind measured progress */
  const s = slow4({ services: [{ name: "Spooler", originalState: "running", finalState: "stopped", restartAttempted: true }], steps: [{ tool: "powershell", exitCode: 1 }], verification: [{ check: "temp_cleanup", before: 12, after: 3 }], status: "failed" }); assert.equal(assessResult4(s).derived, "failed");
  assert.equal(assessResult4(base4({ steps: [{ tool: "sfc", exitCode: 1 }], status: "failed" })).derived, "failed"); assert.equal(assessResult4(base4({ steps: [{ tool: "dism", exitCode: 3010 }], status: "inconclusive" })).reasons.includes("no_verification_defined_for_this_fix"), true);
});
test("RV4-11 shape: /4 allows no legacy `outcome`, no unknown keys, no mixing; the paste parser accepts a good /4 and refuses a bad one; /1 /2 /3 parse exactly as before", () => {
  assert.ok(shapeProblems({ ...slow4(), outcome: "completed" }).includes("unknown_key:outcome"), "no legacy outcome inside /4");
  assert.ok(shapeProblems({ ...slow4(), status: "completed" }).includes("bad_status")); assert.ok(shapeProblems({ ...slow4(), schema: SCHEMA_V3 }).includes("bad_schema"));
  for (const j of [null, [], 5, "x"]) assert.deepEqual(shapeProblems(j), ["not_an_object"]);
  assert.ok(shapeProblems({ ...slow4(), mode: "nope" }).includes("bad_mode")); assert.ok(shapeProblems({ ...slow4(), steps: [{ tool: "rm", exitCode: 0 }] }).includes("bad_step:0"));
  const signed = signResult({ ...slow4(), ...ID, nonce: crypto.randomBytes(32).toString("base64url"), issuedAt: ISO }, newDeviceKey().privateKeyPem);
  const p = parseAgentPaste(JSON.stringify(signed)); assert.equal(p.ok, true, JSON.stringify(p.errors)); assert.equal(p.data.schema, SCHEMA_V4); assert.equal(p.data.status, "success"); assert.equal(p.data.authenticated, false, "parsing never authenticates"); assert.deepEqual(p.data.verification, [{ check: "temp_cleanup", before: 12, after: 0 }]);
  assert.equal(parseAgentPaste(JSON.stringify({ ...signed, status: "done" })).ok, false); assert.equal(parseAgentPaste(JSON.stringify({ ...signed, verification: [{ check: "temp_cleanup", before: 1, after: 0, result: "pass" }] })).ok, false);
  assert.equal(parseAgentPaste(JSON.stringify({ ...signed, outcome: "completed" })).ok, false);
  const key = newDeviceKey(), l3 = signResult({ ...v3(), ...ID, nonce: crypto.randomBytes(32).toString("base64url"), issuedAt: ISO }, key.privateKeyPem), l2 = signResult({ ...v2(), ...ID, nonce: crypto.randomBytes(32).toString("base64url"), issuedAt: ISO }, key.privateKeyPem);
  assert.equal(parseAgentPaste(JSON.stringify(l3)).ok, true); assert.equal(parseAgentPaste(JSON.stringify(l3)).data.outcome, "completed"); assert.equal(parseAgentPaste(JSON.stringify(l2)).ok, true);
  assert.equal(parseAgentPaste(JSON.stringify({ schema: "velodesk-agent-result/1", mode: "scan", report: ["OS: x"] })).ok, true);
  assert.equal(parseAgentPaste(JSON.stringify({ ...l3, schema: "velodesk-agent-result/5" })).ok, false);
});
test("RV4-12 backward compatibility of the signature layer: /2, /3 and /4 all verify; a tampered status of any of them does not; an unknown schema is refused", async () => {
  const key = newDeviceKey(), store = createMemoryStore(), challenges = createChallengeService({ store, now: () => T0 });
  const cases = [["dns", v2()], ["sfc", v3()], ["slow", slow4()]];
  for (const [fixId, body] of cases) {
    const mk = async () => { const nonce = (await challenges.issue({ deviceId: ID.deviceId, runId: ID.runId, fixId })).nonce; return signResult({ ...body, ...ID, nonce, issuedAt: ISO }, key.privateKeyPem); };
    const good = await mk(); assert.equal((await verifySignedResult(good, { devicePublicKeyPem: key.publicKeyPem, challenges, expect: { ...ID, fixId } })).ok, true, body.schema);
    const t = await mk(); const flipped = { ...t, ...(t.status ? { status: t.status === "success" ? "partial" : "success" } : { outcome: t.outcome === "completed" ? "error" : "completed" }) };
    assert.equal((await verifySignedResult(flipped, { devicePublicKeyPem: key.publicKeyPem, challenges, expect: { ...ID, fixId } })).reason, "bad_signature", "the status is inside the signed bytes: " + body.schema);
    const added = { ...(await mk()), verification: [{ check: "temp_cleanup", before: 1, after: 0 }] }; assert.equal((await verifySignedResult(added, { devicePublicKeyPem: key.publicKeyPem, challenges, expect: { ...ID, fixId } })).ok, false);
  }
  const g = await (async () => { const nonce = (await challenges.issue({ deviceId: ID.deviceId, runId: ID.runId, fixId: "slow" })).nonce; return signResult({ ...slow4(), schema: "velodesk-agent-result/5", ...ID, nonce, issuedAt: ISO }, key.privateKeyPem); })();
  assert.equal((await verifySignedResult(g, { devicePublicKeyPem: key.publicKeyPem, challenges, expect: { ...ID, fixId: "slow" } })).reason, "unsigned_schema");
  assert.equal(RESULT_SCHEMA_V4, SCHEMA_V4);
});
test("RV4-13 end to end through the server flow: a legacy /2 result is accepted exactly as before and comes back as inconclusive (original kept); a /4 verified success is success; a replay still fails", async () => {
  const w = await world();
  const rs = createRunStart({ store: w.store, authority: w.authority, devices: w.devices, auditStrict: (e) => w.chain.append(e), audit: w.chain.sink, now: w.now });
  const iso = () => new Date(w.clock.t).toISOString();
  async function run(fixId, make) {
    const r = await req(w, w.P.tech1, fixId, { idempotencyKey: "v4-" + Math.random() });
    assert.equal((await w.authority.decide(T, r.approvalId, { approverPersonId: w.P.tech2, decision: "approve" })).ok, true);
    const runId = newRunId(), b = await rs.beginRun(T, { approvalId: r.approvalId, runId, deviceId: w.deviceId, fixId, ticketId: 7, requesterRef: w.P.tech1 }); assert.equal(b.ok, true, JSON.stringify(b));
    const raw = make({ runId, nonce: b.nonce, deviceId: w.deviceId, issuedAt: iso() }), before = JSON.stringify(raw);
    const a = await rs.acceptResult(T, raw, { runId, fixId }); assert.equal(JSON.stringify(raw), before, "the server never edits the received result"); return { a, raw, runId };
  }
  const legacy = await run("dns", (id) => signResult({ schema: RESULT_SCHEMA_V2, mode: "dns", outcome: "completed", adminRun: false, command: byId.dns.cmd, after: ["ok"], ...id }, w.dk.privateKeyPem));
  assert.equal(legacy.a.ok, true, JSON.stringify(legacy.a)); assert.equal(legacy.a.result.unifiedStatus, "inconclusive"); assert.equal(legacy.a.result.originalStatus, "completed"); assert.equal(legacy.a.result.originalSchema, RESULT_SCHEMA_V2); assert.equal(legacy.a.result.authenticated, true); assert.equal(legacy.a.result.proven, false);
  const v4dns = await run("dns", (id) => signResult({ ...base4({ mode: "dns", command: byId.dns.cmd, adminRun: true, restorePoint: { status: "not_attempted" }, steps: [{ tool: "ipconfig", exitCode: 0 }], status: "inconclusive" }), ...id }, w.dk.privateKeyPem));
  assert.equal(v4dns.a.ok, true, JSON.stringify(v4dns.a)); assert.equal(v4dns.a.result.unifiedStatus, "inconclusive"); assert.equal(v4dns.a.result.originalSchema, SCHEMA_V4); assert.deepEqual(v4dns.a.result.reasons, ["verification_missing"], "dns needs its measured check now (Phase 3)");
  const lie = await run("dns", (id) => signResult({ ...base4({ mode: "dns", command: byId.dns.cmd, adminRun: true, restorePoint: { status: "not_attempted" }, steps: [{ tool: "ipconfig", exitCode: 0 }], status: "success" }), ...id }, w.dk.privateKeyPem));
  assert.equal(lie.a.ok, true, "the signature is valid: the run settles"); assert.equal(lie.a.result.unifiedStatus, "failed", "but a success claimed without proof is never reported as success"); assert.equal(lie.a.result.proven, false); assert.ok(lie.a.result.problems.includes("status_overstated"));
  assert.equal((await rs.acceptResult(T, legacy.raw, { runId: legacy.runId, fixId: "dns" })).ok, false, "replay of the same result is refused");
});
test("RV4-14 the agent (ps1) can no longer produce /3 or /2: only /4 appears in its result builder, and the old code paths are gone", () => {
  const ps = fs.readFileSync("agent/endpoint/VeloDesk-EndpointAgent.ps1", "utf8");
  assert.match(ps, /schema='velodesk-agent-result\/4'/); assert.doesNotMatch(ps, /schema='velodesk-agent-result\/[123]'/); assert.doesNotMatch(ps, /outcome=\$o\.outcome/);
  assert.match(ps, /unifiedStatus|Get-ResultStatus/);
  const doc = fs.readFileSync("lib/fix/result-v4.mjs", "utf8"); assert.doesNotMatch(doc.replace(/\/\*[\s\S]*?\*\//g, ""), /"completed"\s*:\s*\{\s*status:\s*"success"/);
});
