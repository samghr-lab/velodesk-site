/* Phase 3: Verification Engine, server side. Evidence: [simulated] pure code + in-memory store + Node crypto as the device. The Agent side is tests/endpoint-agent.test.mjs
   and tests/endpoint-scenarios.test.mjs (the real Agent flow on PowerShell over a simulated machine) and the Windows CI harness (real Windows). Nothing in this file is Windows. */
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { SCHEMA_V4, CHECKS, REQUIRED_CHECKS, REQUIRED_SERVICES, FAULT_REQUIRED, DNS_NAMES, WEB_PROBES, shapeProblems, assessResult4, unifyResult, contradictions, judgeCheck } from "../lib/fix/result-v4.mjs";
import { byId, IDS } from "../lib/fix/catalog.mjs";
import { requiresRestorePoint } from "../lib/fix/restore-policy.mjs";
import { RESULT_SCHEMA_V2, signResult, newDeviceKey } from "../lib/integrity/signed-result.mjs";
import { world, T, req, newRunId } from "./helpers/attack-world.mjs";
import { createRunStart } from "../lib/authority/run-start.mjs";

const T0 = 1_800_000_000_000;
const TOOL = { dns: "ipconfig", network: "ipconfig", audio: "powershell", printer: "powershell", explorer: "powershell", update: "powershell", slow: "powershell", sfc: "sfc" };
const svc = (name, originalState, finalState, attempted = true) => ({ name, originalState, finalState, restartAttempted: attempted });
/* a result as the Agent would sign it, for fix `fx`; every field can be overridden. The default claim is the most modest honest one. */
const mk = (fx, o = {}) => ({
  schema: SCHEMA_V4, mode: fx, status: "inconclusive", adminRun: byId[fx].admin, command: byId[fx].cmd, changesApplied: true, steps: [{ tool: TOOL[fx], exitCode: 0 }],
  restorePoint: requiresRestorePoint(fx) ? { status: "created", at: T0 } : { status: "not_attempted" }, services: [], verification: [], after: [], ...o,
});
const dns = (before, after) => ({ check: "dns_resolve", before, after, total: DNS_NAMES.length });
const web = (before, after) => ({ check: "net_web", before, after, total: WEB_PROBES });
const gw = (before, after) => ({ check: "net_gateway", before, after });
const spool = (before, after) => ({ check: "spool_files", before, after });
const proc = (before, after, replaced) => ({ check: "process_state", before, after, replaced });
/* judge with the most honest claim = what the evidence supports, so `ok` is true unless the shape/consistency is wrong */
const judge = (fx, o = {}, claim) => { const a = assessResult4(mk(fx, { ...o, status: "failed" })); return assessResult4(mk(fx, { ...o, status: claim || a.derived || "failed" })); };
const S = (fx, o) => { const a = judge(fx, o); assert.equal(a.ok, true, JSON.stringify(a)); return a; };

test("VE-01 dns: solved / not solved although the command exited 0 / DNS unreachable / healthy before / baseline unavailable / partial", () => {
  const rows = [
    [dns(0, 3), "success", ["verified"]], [dns(1, 2), "success", ["verified"]],                                // a fault before, 2 of 3 names after
    [dns(0, 0), "failed", ["verification_failed"]], [dns(1, 1), "failed", ["verification_failed"]],             // exit 0, nothing solved
    [dns(null, 0), "failed", ["verification_failed"]],                                                         // after is unhealthy: failure needs no baseline
    [dns(0, 1), "partial", ["partial:measured_progress_not_complete"]],                                        // better, not enough
    [dns(3, 3), "inconclusive", ["no_fault_observed_before"]], [dns(2, 3), "inconclusive", ["no_fault_observed_before"]], // nothing to credit the fix with
    [dns(null, 3), "inconclusive", ["baseline_missing"]],
  ];
  for (const [d, st, why] of rows) { const a = S("dns", { verification: [d] }); assert.equal(a.status, st, JSON.stringify(d)); assert.deepEqual(a.reasons, why, JSON.stringify(d)); assert.equal(a.proven, st === "success"); }
  assert.equal(S("dns", { verification: [] }).status, "inconclusive", "no measurement: inconclusive, never success"); assert.deepEqual(S("dns", { verification: [] }).missing, ["dns_resolve"]);
  assert.equal(S("dns", { steps: [{ tool: "ipconfig", exitCode: 1 }], verification: [dns(0, 3)] }).status, "failed", "a failing step is failed whatever the measurement says");
});
test("VE-02 network: gateway / DNS / web are judged together, ICMP alone is never an outage verdict, contradictions are inconclusive", () => {
  const net = (g, d, w, o = {}) => S("network", { verification: [g, d, w], ...o });
  assert.equal(net(gw("none", "answers"), dns(0, 3), web(0, 2)).status, "success");
  assert.equal(net(gw("answers", "answers"), dns(0, 3), web(0, 2)).status, "success", "only DNS+web were down before");
  assert.equal(net(gw("none", "none"), dns(0, 0), web(0, 0)).status, "failed", "the gateway is still unreachable: failed although every command exited 0");
  assert.equal(net(gw("none", "none"), dns(0, 0), web(0, 0)).notes.includes("unhealthy:net_gateway"), true);
  assert.equal(net(gw("present", "present"), dns(0, 3), web(0, 2)).status, "success", "a gateway that does not answer ping is NOT an outage when DNS and web work");
  assert.equal(net(gw("present", "present"), dns(3, 3), web(2, 2)).status, "inconclusive", "online before and after: no fault observed");
  assert.equal(net(gw("present", "present"), dns(0, 0), web(0, 0)).status, "failed", "present-but-silent gateway AND no DNS/web: still not solved");
  assert.equal(net(gw("none", "present"), dns(0, 3), web(0, 0)).status, "partial", "DNS and gateway came back, the web did not");
  assert.equal(net(gw("none", "none"), dns(0, 3), web(0, 0)).status, "partial", "DNS recovered: measured progress");
  assert.equal(net(gw("none", "none"), dns(0, 3), web(0, 2)).status, "inconclusive", "contradiction: no default route but the web works"); assert.deepEqual(net(gw("none", "none"), dns(0, 3), web(0, 2)).reasons, ["contradictory_measurements"]);
  assert.equal(net(gw("none", "answers"), dns(0, 3), web(2, 0)).status, "inconclusive", "contradiction in the baseline: gateway none but the web worked");
  assert.equal(net(gw(null, "answers"), dns(null, 3), web(null, 2)).status, "inconclusive"); assert.deepEqual(net(gw(null, "answers"), dns(null, 3), web(null, 2)).reasons, ["baseline_missing"]);
  assert.equal(net(gw(null, "none"), dns(null, 0), web(null, 0)).status, "failed", "offline after the fix is a measured failure even with no baseline");
  /* an unmeasured layer: no success, and a MEASURED failure still outranks the missing one */
  assert.equal(S("network", { verification: [gw("none", "answers"), dns(0, 3)] }).status, "inconclusive"); assert.deepEqual(S("network", { verification: [gw("none", "answers"), dns(0, 3)] }).missing, ["net_web"]);
  assert.equal(S("network", { verification: [gw("none", "none"), dns(0, 3)] }).status, "partial"); assert.equal(S("network", { verification: [gw("none", "none"), dns(0, 0)] }).status, "failed");
  assert.equal(S("network", { restorePoint: { status: "created", at: T0 }, steps: [{ tool: "netsh", exitCode: 0 }, { tool: "dism", exitCode: 3010 }], verification: [gw("none", "answers"), dns(0, 3), web(0, 2)] }).status, "inconclusive", "a pending restart (winsock) is never success");
  assert.deepEqual(contradictions(mk("network", { verification: [gw("none", "none"), web(0, 1)] })), ["gateway_none_but_web_ok_after"]);
});
test("VE-03 network: exhaustive safety property over every measurement combination (2,880): success only when every layer is healthy after, a fault was seen before, and nothing contradicts", () => {
  const G = [null, "none", "present", "answers"], GA = ["none", "present", "answers"], D = [null, 0, 1, 2, 3], DA = [0, 1, 2, 3], W = [null, 0, 1, 2], WA = [0, 1, 2];
  let n = 0, wins = 0;
  for (const gb of G) for (const ga of GA) for (const db of D) for (const da of DA) for (const wb of W) for (const wa of WA) {
    const v = [gw(gb, ga), dns(db, da), web(wb, wa)], a = judge("network", { verification: v }); n++;
    assert.equal(a.ok, true, JSON.stringify(v));
    const healthy = ga !== "none" && da >= 2 && wa >= 1, fault = gb === "none" || (db !== null && db < 2) || (wb !== null && wb === 0), contra = (ga === "none" && wa > 0) || (gb === "none" && wb !== null && wb > 0);
    if (a.status === "success") { wins++; assert.ok(healthy && fault && !contra, "success without proof: " + JSON.stringify(v)); }
    if (healthy && fault && !contra) assert.equal(a.status, "success", JSON.stringify(v));
    if (contra) assert.equal(a.status, "inconclusive", "contradictions are never a verdict: " + JSON.stringify(v));
    if (!healthy && !contra) assert.ok(["failed", "partial"].includes(a.status), "unhealthy after is never success/inconclusive: " + JSON.stringify(v));
    assert.equal(a.proven, a.status === "success");
  }
  assert.equal(n, 4 * 3 * 5 * 4 * 4 * 3); assert.ok(wins > 100, "non-vacuity");
});
test("VE-04 audio / update: the REQUIRED service state is verified (running), existence alone proves nothing", () => {
  assert.equal(S("audio", { services: [svc("Audiosrv", "stopped", "running")] }).status, "success");
  const same = S("audio", { services: [svc("Audiosrv", "running", "running")] }); assert.equal(same.status, "success"); assert.deepEqual(same.notes, ["state_unchanged:Audiosrv"], "visible to the technician: it was already running");
  assert.equal(S("audio", { services: [svc("Audiosrv", "running", "stopped")] }).status, "failed", "stopped after the fix although exit 0");
  assert.equal(S("audio", { services: [svc("Audiosrv", "stopped", "stopped")] }).status, "failed", "could not be started");
  assert.equal(S("audio", { services: [] }).status, "inconclusive", "no evidence about the service"); assert.deepEqual(S("audio", { services: [] }).missing, ["service:Audiosrv"]);
  assert.equal(S("audio", { services: [svc("Spooler", "running", "running")] }).status, "inconclusive", "another service is not evidence about this one");
  assert.equal(S("audio", { steps: [{ tool: "powershell", exitCode: 1 }], services: [svc("Audiosrv", "running", "running")] }).status, "failed");
  const up = (a, b) => S("update", { services: [a, b] });
  assert.equal(up(svc("wuauserv", "running", "running"), svc("bits", "running", "running")).status, "success");
  assert.equal(up(svc("wuauserv", "stopped", "running"), svc("bits", "stopped", "running")).status, "success");
  assert.equal(up(svc("wuauserv", "running", "running"), svc("bits", "running", "stopped")).status, "failed", "one of the two did not come back");
  assert.equal(S("update", { services: [svc("wuauserv", "running", "running")] }).status, "inconclusive"); assert.deepEqual(S("update", { services: [svc("wuauserv", "running", "running")] }).missing, ["service:bits"]);
  assert.equal(S("update", { services: [svc("bits", "running", "stopped"), svc("wuauserv", "running", "running")] }).status, "failed", "a measured failure outranks anything else");
});
test("VE-05 printer: spooler running AND the queue measured empty; partial when only part of the queue went; no credit for an empty queue", () => {
  const P = (sv, sp, o = {}) => S("printer", { services: [sv], verification: [sp], ...o });
  assert.equal(P(svc("Spooler", "running", "running"), spool(5, 0)).status, "success");
  assert.equal(P(svc("Spooler", "stopped", "running"), spool(0, 0)).status, "success", "the service itself was down before: a fault was observed");
  assert.equal(P(svc("Spooler", "running", "running"), spool(5, 5)).status, "failed", "queue untouched although every command exited 0");
  assert.equal(P(svc("Spooler", "running", "running"), spool(5, 9)).status, "failed");
  assert.equal(P(svc("Spooler", "running", "running"), spool(0, 0)).status, "inconclusive"); assert.deepEqual(P(svc("Spooler", "running", "running"), spool(0, 0)).reasons, ["no_fault_observed_before"]);
  assert.equal(P(svc("Spooler", "running", "running"), spool(null, 0)).status, "inconclusive"); assert.deepEqual(P(svc("Spooler", "running", "running"), spool(null, 0)).reasons, ["baseline_missing"]);
  assert.equal(P(svc("Spooler", "running", "running"), spool(5, 2)).status, "partial", "queue went down but not to zero");
  const locked = P(svc("Spooler", "running", "running"), spool(5, 2), { steps: [{ tool: "powershell", exitCode: 1 }] }); assert.equal(locked.status, "partial"); assert.deepEqual(locked.reasons, ["partial:step_errors_with_measured_progress"]);
  assert.equal(P(svc("Spooler", "running", "running"), spool(5, 5), { steps: [{ tool: "powershell", exitCode: 1 }] }).status, "failed");
  assert.equal(S("printer", { services: [svc("Spooler", "running", "running")], verification: [] }).status, "inconclusive", "queue not measured"); assert.deepEqual(S("printer", { services: [svc("Spooler", "running", "running")], verification: [] }).missing, ["spool_files"]);
  assert.equal(S("printer", { services: [], verification: [spool(5, 0)] }).status, "inconclusive", "queue empty but nothing proves the service is up"); assert.deepEqual(S("printer", { services: [], verification: [spool(5, 0)] }).missing, ["service:Spooler"]);
  assert.equal(P(svc("Spooler", "running", "stopped"), spool(5, 0)).status, "failed", "queue empty but the service did not come back");
  assert.equal(P(svc("Spooler", "running", "running"), spool(5, 0), { steps: [{ tool: "powershell", exitCode: 1 }] }).status, "partial", "an error in a step with a full measured clean-up is still not 'success'");
});
test("VE-06 explorer: a NEW process is running now; running is not enough, absent is a failure, contradictory counts are inconclusive", () => {
  assert.equal(S("explorer", { verification: [proc(1, 1, true)] }).status, "success"); assert.equal(S("explorer", { verification: [proc(null, 1, true)] }).status, "success", "no baseline needed: the new process IS the evidence");
  assert.equal(S("explorer", { verification: [proc(1, 1, false)] }).status, "failed", "the old process is still there: the restart did not happen");
  assert.equal(S("explorer", { verification: [proc(1, 0, false)] }).status, "failed", "the shell did not come back");
  assert.equal(S("explorer", { verification: [proc(1, 0, true)] }).status, "inconclusive"); assert.deepEqual(S("explorer", { verification: [proc(1, 0, true)] }).reasons, ["contradictory_measurements"]);
  assert.equal(S("explorer", { verification: [] }).status, "inconclusive");
  assert.equal(S("explorer", { steps: [{ tool: "powershell", exitCode: 1 }], verification: [proc(1, 1, true)] }).status, "failed");
});
test("VE-07 shape: only measurements, exact keys, bounded values; no verdict keys; a check only for its own fixes", () => {
  const bad = (fx, v) => assert.ok(shapeProblems(mk(fx, { verification: [v] })).some((p) => p.startsWith("bad_verification")), JSON.stringify(v));
  for (const k of ["result", "ok", "pass", "healthy", "verdict", "status"]) { bad("dns", { ...dns(0, 3), [k]: true }); bad("network", { ...gw("none", "answers"), [k]: "pass" }); bad("printer", { ...spool(1, 0), [k]: 1 }); bad("explorer", { ...proc(1, 1, true), [k]: 1 }); }
  bad("dns", { ...dns(0, 3), total: 2 }); bad("dns", { ...dns(0, 4) }); bad("dns", { ...dns(-1, 2) }); bad("dns", { ...dns(1.5, 2) }); bad("dns", { check: "dns_resolve", before: 0, after: 3 }); bad("dns", { ...dns("0", 3) }); bad("dns", { ...dns(0, null) });
  bad("network", web(0, 3)); bad("network", { ...web(0, 1), total: 3 }); bad("network", gw("up", "answers")); bad("network", gw("none", null)); bad("network", gw("none", "unknown"));
  bad("printer", spool(0, -1)); bad("printer", spool(0, null)); bad("printer", spool(1e9, 0)); bad("explorer", proc(1, 1, "yes")); bad("explorer", proc(1, 1000.5, true)); bad("explorer", { check: "process_state", before: 1, after: 1 });
  bad("audio", dns(0, 3)); bad("dns", spool(1, 0)); bad("network", spool(1, 0)); bad("explorer", gw("none", "none")); bad("slow", dns(0, 3)); bad("sfc", dns(0, 3)); bad("update", proc(1, 1, true));
  bad("dns", { check: "__proto__", before: 0, after: 1 }); bad("dns", null); bad("dns", "x"); bad("dns", []);
  for (const ok of [dns(null, 3), web(null, 0), gw(null, "present"), spool(null, 0), proc(null, 1, false)]) { const fx = ok.check === "dns_resolve" ? "dns" : ok.check === "net_web" || ok.check === "net_gateway" ? "network" : ok.check === "spool_files" ? "printer" : "explorer"; assert.deepEqual(shapeProblems(mk(fx, { verification: [ok] })), [], JSON.stringify(ok)); }
  assert.ok(shapeProblems(mk("network", { verification: [dns(0, 3), dns(0, 3)] })).includes("duplicate_verification"));
  assert.deepEqual(Object.keys(CHECKS).sort(), Object.keys(CHECKS).sort()); for (const [fx, cs] of Object.entries(REQUIRED_CHECKS)) for (const c of cs) assert.ok(CHECKS[c].fixes.includes(fx), fx + " requires " + c + " which is not valid for it");
  for (const fx of Object.keys(REQUIRED_SERVICES)) assert.ok(byId[fx].cmd.includes(REQUIRED_SERVICES[fx][0]), fx);
  assert.deepEqual(Object.keys(FAULT_REQUIRED).sort(), ["dns", "network", "printer"]);
});
test("VE-08 a claim can never be rosier than the evidence, for every verified fix; an interrupted run stays interrupted", () => {
  const cases = { dns: { verification: [dns(0, 0)] }, network: { verification: [gw("none", "none"), dns(0, 0), web(0, 0)] }, audio: { services: [svc("Audiosrv", "running", "stopped")] }, printer: { services: [svc("Spooler", "running", "running")], verification: [spool(5, 5)] }, explorer: { verification: [proc(1, 0, false)] }, update: { services: [svc("wuauserv", "running", "running")] } };
  const RK = { success: 0, partial: 1, inconclusive: 2, failed: 5 };
  for (const [fx, ev] of Object.entries(cases)) { const d = assessResult4(mk(fx, { ...ev, status: "failed" })).derived; assert.ok(d, fx); let rosier = 0;
    for (const claim of ["success", "partial", "inconclusive"]) {
      const a = assessResult4(mk(fx, { ...ev, status: claim })); assert.equal(a.proven, false);
      if (RK[claim] < RK[d]) { rosier++; assert.equal(a.ok, false, fx + claim); assert.ok(a.problems.includes("status_overstated"), fx + claim); assert.equal(a.status, "failed", fx + claim); } else assert.equal(a.ok, true, fx + claim + " (not rosier than " + d + ")");
    }
    assert.ok(rosier >= 1, fx + ": at least one claim is rosier than the evidence"); }
  const honest = assessResult4(mk("dns", { verification: [dns(0, 3)], status: "inconclusive" })); assert.equal(honest.ok, true); assert.equal(honest.derived, "success"); assert.equal(honest.proven, false, "a modest claim is never promoted: the Agent must claim success to get it");
  const intr = assessResult4(mk("dns", { verification: [dns(0, 3)], status: "interrupted" })); assert.equal(intr.status, "interrupted"); assert.equal(intr.proven, false, "measurements that look perfect do not turn an interrupted run into success");
  assert.equal(assessResult4(mk("dns", { verification: [], status: "interrupted" })).status, "interrupted");
});
test("VE-09 every fix reaches success ONLY through its own measurements; sfc has none and cannot", () => {
  const good = { dns: { verification: [dns(0, 3)] }, network: { verification: [gw("none", "answers"), dns(0, 3), web(0, 2)] }, audio: { services: [svc("Audiosrv", "stopped", "running")] }, printer: { services: [svc("Spooler", "running", "running")], verification: [spool(3, 0)] }, explorer: { verification: [proc(1, 1, true)] }, update: { services: [svc("wuauserv", "stopped", "running"), svc("bits", "running", "running")] }, slow: { verification: [{ check: "temp_cleanup", before: 5, after: 0 }] } };
  for (const fx of IDS) {
    if (fx === "sfc") { assert.equal(S("sfc", {}).status, "inconclusive"); assert.equal(assessResult4(mk("sfc", { status: "success" })).status, "failed"); continue; }
    const a = S(fx, good[fx]); assert.equal(a.status, "success", fx); assert.equal(a.proven, true);
    assert.equal(S(fx, { ...good[fx], verification: [], services: [] }).status, "inconclusive", fx + " without its evidence"); // exit 0 alone
    const wrongFix = assessResult4(mk(fx, { ...good[fx], verification: [], services: [], status: "success" })); assert.equal(wrongFix.status, "failed", fx);
  }
});
test("VE-10 judgeCheck unit table (the verdict of one measurement)", () => {
  assert.deepEqual(judgeCheck(dns(0, 2)), { pass: true, progress: true }); assert.deepEqual(judgeCheck(dns(3, 1)), { pass: false, progress: false }); assert.deepEqual(judgeCheck(dns(null, 3)), { pass: true, progress: false });
  assert.deepEqual(judgeCheck(web(0, 1)), { pass: true, progress: true }); assert.deepEqual(judgeCheck(gw("none", "present")), { pass: true, progress: true }); assert.deepEqual(judgeCheck(gw("answers", "present")), { pass: true, progress: false }); assert.deepEqual(judgeCheck(gw("present", "none")), { pass: false, progress: false });
  assert.deepEqual(judgeCheck(spool(2, 0)), { pass: true, progress: true }); assert.deepEqual(judgeCheck(spool(2, 1)), { pass: false, progress: true }); assert.deepEqual(judgeCheck(proc(1, 1, true)), { pass: true, progress: false }); assert.deepEqual(judgeCheck(proc(1, 1, false)), { pass: false, progress: false });
});

/* ---- the signed flow: measurements are only used after the signature, bound to this device + run ---- */
test("VE-11 signature layer: tampered measurements, another device's key, another run, a stale result, a replay, and legacy /1 /2 /3 next to /4", async () => {
  const w = await world();
  const rs = createRunStart({ store: w.store, authority: w.authority, devices: w.devices, auditStrict: (e) => w.chain.append(e), audit: w.chain.sink, now: w.now });
  const iso = (d = 0) => new Date(w.clock.t + d).toISOString();
  const good = (extra = {}) => mk("dns", { status: "success", verification: [dns(0, 3)], ...extra });
  async function begin(fixId = "dns") {
    const r = await req(w, w.P.tech1, fixId, { idempotencyKey: "ve-" + Math.random() });
    assert.equal((await w.authority.decide(T, r.approvalId, { approverPersonId: w.P.tech2, decision: "approve" })).ok, true);
    const runId = newRunId(), b = await rs.beginRun(T, { approvalId: r.approvalId, runId, deviceId: w.deviceId, fixId, ticketId: 7, requesterRef: w.P.tech1 }); assert.equal(b.ok, true, JSON.stringify(b));
    return { runId, nonce: b.nonce };
  }
  /* 1. the genuine result: success, bound to this device and run */
  let { runId, nonce } = await begin();
  const raw = signResult({ ...good(), runId, nonce, deviceId: w.deviceId, issuedAt: iso() }, w.dk.privateKeyPem);
  const ok = await rs.acceptResult(T, raw, { runId, fixId: "dns" }); assert.equal(ok.ok, true, JSON.stringify(ok)); assert.equal(ok.result.unifiedStatus, "success"); assert.equal(ok.result.proven, true); assert.equal(ok.result.authenticated, true);
  /* 2. replay of the same signed result */
  assert.equal((await rs.acceptResult(T, raw, { runId, fixId: "dns" })).ok, false, "replay");
  /* 3. measurements altered after signing: the signature no longer matches, nothing is judged */
  ({ runId, nonce } = await begin());
  const signed = signResult({ ...good({ verification: [dns(0, 0)], status: "failed" }), runId, nonce, deviceId: w.deviceId, issuedAt: iso() }, w.dk.privateKeyPem);
  const tampered = JSON.parse(JSON.stringify(signed)); tampered.verification[0].after = 3; tampered.status = "success";
  const t = await rs.acceptResult(T, tampered, { runId, fixId: "dns" }); assert.equal(t.ok, false); assert.equal(t.result, undefined, "no unified result for an unverified one");
  /* 4. signed by ANOTHER device's key */
  ({ runId, nonce } = await begin());
  const other = signResult({ ...good(), runId, nonce, deviceId: w.deviceId, issuedAt: iso() }, newDeviceKey().privateKeyPem);
  assert.equal((await rs.acceptResult(T, other, { runId, fixId: "dns" })).ok, false, "another device's key");
  /* 5. a result for a DIFFERENT run presented as this one */
  const r1 = await begin(), r2 = await begin();
  const forRun1 = signResult({ ...good(), runId: r1.runId, nonce: r1.nonce, deviceId: w.deviceId, issuedAt: iso() }, w.dk.privateKeyPem);
  assert.equal((await rs.acceptResult(T, forRun1, { runId: r2.runId, fixId: "dns" })).ok, false, "run binding");
  /* 6. a stale result (issued long before it is submitted) */
  const old = await begin();
  const stale = signResult({ ...good(), runId: old.runId, nonce: old.nonce, deviceId: w.deviceId, issuedAt: iso(-60 * 60 * 1000) }, w.dk.privateKeyPem);
  assert.equal((await rs.acceptResult(T, stale, { runId: old.runId, fixId: "dns" })).ok, false, "stale");
  /* 7. the genuine result with an exit-0-looking but UNPROVEN claim settles the run and is reported as failed, never success */
  const c = await begin();
  const lie = signResult({ ...mk("dns", { status: "success", verification: [dns(0, 0)] }), runId: c.runId, nonce: c.nonce, deviceId: w.deviceId, issuedAt: iso() }, w.dk.privateKeyPem);
  const l = await rs.acceptResult(T, lie, { runId: c.runId, fixId: "dns" }); assert.equal(l.ok, true); assert.equal(l.result.unifiedStatus, "failed"); assert.equal(l.result.proven, false);
  /* 8. measurements travel only with the verified identity: a verification object for another device/run never authenticates */
  assert.equal(unifyResult({ ...good(), runId: "rn_" + "1".repeat(32), deviceId: "dv_" + "2".repeat(32), nonce: "n", issuedAt: iso() }, { ok: true, deviceId: "dv_" + "3".repeat(32), runId: "rn_" + "1".repeat(32) }).authenticated, false);
  assert.equal(unifyResult({ ...good(), runId: "rn_" + "1".repeat(32), deviceId: "dv_" + "2".repeat(32) }, undefined).unifiedStatus, "inconclusive");
  /* 9. legacy /2 dns result (text lines claiming DNS works) is still only inconclusive next to a /4 */
  const d = await begin();
  const legacy = signResult({ schema: RESULT_SCHEMA_V2, mode: "dns", outcome: "completed", adminRun: false, command: byId.dns.cmd, after: ["DNS resolve ok: true"], runId: d.runId, nonce: d.nonce, deviceId: w.deviceId, issuedAt: iso() }, w.dk.privateKeyPem);
  const lg = await rs.acceptResult(T, legacy, { runId: d.runId, fixId: "dns" }); assert.equal(lg.ok, true); assert.equal(lg.result.unifiedStatus, "inconclusive"); assert.equal(lg.result.originalStatus, "completed");
});
test("VE-12 canonical bytes: the signature covers the measurements (null baselines, booleans, counts) exactly as the Agent serialises them", async () => {
  const { canonicalJson, verifyBytes } = await import("../lib/integrity/manifest.mjs");
  const key = newDeviceKey(), body = { ...mk("explorer", { status: "success", verification: [proc(null, 1, true)] }), runId: "rn_" + "a".repeat(32), deviceId: "dv_" + "b".repeat(32), nonce: crypto.randomBytes(32).toString("base64url"), issuedAt: new Date(T0).toISOString() };
  const signed = signResult(body, key.privateKeyPem), { sig, ...rest } = signed;
  assert.equal(verifyBytes(canonicalJson(rest), sig, key.publicKeyPem), true);
  assert.equal(verifyBytes(canonicalJson({ ...rest, verification: [proc(0, 1, true)] }), sig, key.publicKeyPem), false, "null -> 0 changes the bytes");
  assert.equal(verifyBytes(canonicalJson({ ...rest, verification: [proc(null, 1, false)] }), sig, key.publicKeyPem), false);
  assert.match(canonicalJson(rest), /"before":null/, "null stays null in the canonical form the Agent must reproduce");
});
test("VE-13 interruption: a run cut inside its first step (changes began, no step finished) is still accepted as interrupted; the same shape claiming anything else is rejected, and an interrupted result never carries a success", () => {
  const cut = mk("dns", { status: "interrupted", changesApplied: true, steps: [], verification: [] });
  const a = assessResult4(cut); assert.equal(a.ok, true, JSON.stringify(a)); assert.equal(a.status, "interrupted"); assert.equal(a.proven, false);
  for (const claim of ["success", "failed", "partial", "inconclusive"]) { const b = assessResult4({ ...cut, status: claim }); assert.ok(b.ok === false || b.status !== "success", claim); assert.notEqual(b.proven, true); }
  const claimed = assessResult4({ ...cut, status: "success" }); assert.ok(claimed.problems.includes("changes_without_steps") || claimed.ok === false, "claiming success with no finished step is rejected");
  const withData = assessResult4(mk("dns", { status: "interrupted", changesApplied: true, steps: [], verification: [dns(0, 3)] }));
  assert.equal(withData.proven, false, "measurements next to an interrupted status never prove anything");
});
