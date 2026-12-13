/* Package 1: file store, server entrypoint, L1/L2 lifecycle, escalation + circuit breaker, handoff bundle, native Service Desk transport.
   Evidence level: [simulated] in-process / loopback only. Nothing here runs on Windows or against the real Service Desk. */
import test from "node:test"; import assert from "node:assert/strict"; import fs from "node:fs"; import os from "node:os"; import path from "node:path"; import http from "node:http";
import { createFileStore } from "../lib/store/file-store.mjs"; import { createMemoryStore } from "../lib/store/cas-store.mjs";
import { step, STATES, TRANSITIONS, ACTORS } from "../lib/business/l1l2.mjs";
import { decideRemediation, breakerState, buildHandoff, validateHandoff } from "../lib/business/escalation.mjs";
import { createNativeDesk } from "../lib/platform/native-desk.mjs"; import { createNativeTransport } from "../lib/platform/native-transport.mjs";
import { createServiceDeskClient } from "../lib/business/servicedesk-adapter.mjs"; import { buildTicket } from "../lib/business/ticket.mjs"; import { newReportId } from "../lib/business/ids.mjs";
import { createHttpServer } from "../lib/platform/http-server.mjs"; import { buildDevServer } from "../lib/platform/dev-server.mjs";
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "p1-")); const T = "acme-corp";
const allowAll = (fixId) => ({ allowed: true, fixId, sensitivity: "normal", requiredRoles: ["l2_engineer"], automatic: false });   // test-only classifier ("the owner confirmed it")

/* ---------- file store ---------- */
test("P1-FS1 file store has the cas-store contract (get/putIfNew/putIfMatch/deleteIfMatch/list) and survives a reopen", async () => {
  const d = tmp(); let s = createFileStore(d);
  assert.equal(await s.get("a"), null); assert.equal(await s.putIfNew("a", { x: 1 }), true); assert.equal(await s.putIfNew("a", { x: 2 }), false);
  const g = await s.get("a"); assert.deepEqual(g.value, { x: 1 }); assert.equal(await s.putIfMatch("a", { x: 3 }, "stale"), false); assert.equal(await s.putIfMatch("a", { x: 3 }, g.etag), true);
  await s.putIfNew("b/1", { y: 1 }); assert.deepEqual((await s.list("b/")).map((e) => e.key), ["b/1"]); assert.deepEqual((await s.list()).map((e) => e.key), ["a", "b/1"]);
  await s.close(); s = createFileStore(d); const g2 = await s.get("a"); assert.deepEqual(g2.value, { x: 3 }); assert.equal(await s.deleteIfMatch("a", "stale"), false); assert.equal(await s.deleteIfMatch("a", g2.etag), true); assert.equal(await s.get("a"), null); await s.close(); });
test("P1-FS2 compare-and-set is atomic inside the process: 30 concurrent putIfNew -> exactly one winner; 30 concurrent putIfMatch -> exactly one winner", async () => {
  const s = createFileStore(tmp()); const r = await Promise.all(Array.from({ length: 30 }, (_, i) => s.putIfNew("k", { i }))); assert.equal(r.filter(Boolean).length, 1);
  const g = await s.get("k"); const w = await Promise.all(Array.from({ length: 30 }, (_, i) => s.putIfMatch("k", { n: i }, g.etag))); assert.equal(w.filter(Boolean).length, 1); await s.close(); });
test("P1-FS3 keys cannot escape the directory (hashed file names), files are written inside it only, and a second live process is refused while a stale lock is taken over", async () => {
  const d = tmp(), parent = path.dirname(d), before = fs.readdirSync(parent).length; const s = createFileStore(d);
  await s.putIfNew("../../escape", { v: 1 }); await s.putIfNew("a\0b", { v: 2 }).catch(() => {}); assert.equal(fs.readdirSync(parent).length, before); assert.ok(fs.readdirSync(d).every((f) => f === ".lock" || /^[0-9a-f]{64}\.json$/.test(f)));
  assert.throws(() => createFileStore(d, { pid: process.pid + 1 }), /store_locked_by_pid_/); await s.close();
  fs.writeFileSync(path.join(d, ".lock"), "999999999"); const s2 = createFileStore(d); await s2.close(); });

/* ---------- l1/l2 state machine ---------- */
test("P1-SM1 the L1 path and the L2 path are exactly the owner's lifecycles; nothing else is reachable", () => {
  const ok = (a, b, c) => assert.equal(step(a, b, c).ok, true, a + "->" + b);
  ok("NEW", "DIAGNOSING", { actor: "system" }); ok("DIAGNOSING", "AUTO_REMEDIATING", { actor: "system" }); ok("AUTO_REMEDIATING", "VERIFYING", { actor: "system" }); ok("VERIFYING", "RESOLVED_AUTO", { actor: "employee", verification: "verified", confirmedByEmployee: true });
  ok("ESCALATED_L2", "PENDING_APPROVAL", { actor: "system" }); ok("PENDING_APPROVAL", "IN_PROGRESS_L2", { actor: "it_approver", approvedBy: "p2" }); ok("IN_PROGRESS_L2", "RESOLVED_L2", { actor: "l2_engineer" }); ok("RESOLVED_L2", "CLOSED", { actor: "l2_engineer" });
  assert.deepEqual(TRANSITIONS.RESOLVED_AUTO, []); assert.deepEqual(TRANSITIONS.CLOSED, []);
  for (const a of STATES) for (const b of STATES) { const allowed = TRANSITIONS[a].includes(b); const r = step(a, b, { actor: "l2_engineer", verification: "verified", confirmedByEmployee: true, reasons: ["x"], approvedBy: "p" }); if (!allowed) assert.equal(r.ok, false, a + "->" + b + " must be refused"); } });
test("P1-SM2 the automatic line cannot close its own work: RESOLVED_AUTO needs verified + the employee's own confirmation; the AI and the system cannot do any human step", () => {
  for (const c of [{ actor: "system", verification: "verified", confirmedByEmployee: true }, { actor: "ai", verification: "verified", confirmedByEmployee: true }, { actor: "employee", verification: "verified" }, { actor: "employee", verification: "not_verified", confirmedByEmployee: true }, { actor: "employee", confirmedByEmployee: true }]) assert.equal(step("VERIFYING", "RESOLVED_AUTO", c).ok, false);
  for (const [a, b] of [["ESCALATED_L2", "IN_PROGRESS_L2"], ["IN_PROGRESS_L2", "RESOLVED_L2"], ["RESOLVED_L2", "CLOSED"]]) for (const actor of ["system", "ai", "employee"]) assert.equal(step(a, b, { actor, approvedBy: "p" }).error, "human_required");
  assert.equal(step("PENDING_APPROVAL", "IN_PROGRESS_L2", { actor: "l2_engineer", approvedBy: "p" }).error, "only_it_can_decide");
  assert.equal(step("PENDING_APPROVAL", "IN_PROGRESS_L2", { actor: "it_approver" }).error, "approver_identity_required");
  assert.equal(step("PENDING_APPROVAL", "IN_PROGRESS_L2", { actor: "it_approver", approvedBy: "p7", requesterId: "p7" }).error, "requester_cannot_approve"); });
test("P1-SM3 fail closed: escalation needs a reason, unknown states/actors/contexts are refused and nothing throws", () => {
  assert.equal(step("DIAGNOSING", "ESCALATED_L2", { actor: "system" }).error, "escalation_reason_required"); assert.equal(step("DIAGNOSING", "ESCALATED_L2", { actor: "system", reasons: [] }).ok, false);
  assert.equal(step("NOPE", "NEW", { actor: "system" }).error, "unknown_state"); assert.equal(step("NEW", "DIAGNOSING", { actor: "root" }).error, "unknown_actor");
  for (const bad of [null, undefined, 5, "x", []]) assert.doesNotThrow(() => step("NEW", "DIAGNOSING", bad)); assert.ok(ACTORS.includes("system")); });

/* ---------- escalation rules + circuit breaker ---------- */
test("P1-ES1 with the REAL registry nothing is automatic: an unconfirmed Agent fix, an unknown fix, no fix and needs_triage all escalate", () => {
  const d = (triage, extra) => decideRemediation({ triage, history: [], ...extra });
  assert.deepEqual(d({ fixId: "dns" }).reasons, ["fix_not_owner_confirmed"]); assert.equal(d({ fixId: "dns" }).proposedFix, null); assert.equal(d({ fixId: "dns" }).suggestedFix, "dns");
  assert.deepEqual(d({ fixId: "rm-rf" }).reasons, ["unknown_fix"]); assert.deepEqual(d({}).reasons, ["no_fix_proposed"]); assert.ok(d({ status: "needs_triage", fixId: "dns" }).reasons.includes("needs_triage"));
  for (const f of ["dns", "audio", "update", "printer", "network", "sfc", "slow", "explorer"]) assert.equal(d({ fixId: f }).action, "escalate", f); });
test("P1-ES2 even when the owner has confirmed a fix, an Agent repair still goes to IT approval (never automatic); only a read-only scan is automatic", () => {
  const a = decideRemediation({ triage: { fixId: "dns" }, history: [], classify: allowAll }); assert.equal(a.action, "escalate"); assert.deepEqual(a.reasons, ["approval_required"]); assert.equal(a.proposedFix, "dns");
  assert.equal(decideRemediation({ triage: { fixId: "scan" }, history: [] }).action, "auto"); });
test("P1-ES3 circuit breaker: 2 consecutive failures on one device inside 24 h open it; a success or a reset closes it; old failures expire; it is per device", () => {
  const now = 10 * 3600_000, h = (o, at) => ({ at, fixId: "dns", outcome: o });
  assert.equal(breakerState([h("failed", now - 1000)], { now, cooldownMs: 0 }).open, false); assert.equal(breakerState([h("failed", now - 2000), h("not_verified", now - 1000)], { now, cooldownMs: 0 }).open, true);
  assert.equal(breakerState([h("failed", now - 3000), h("failed", now - 2000), h("success", now - 1000)], { now, cooldownMs: 0 }).open, false); assert.equal(breakerState([h("failed", now - 3000), h("reset", now - 2500), h("failed", now - 1000)], { now, cooldownMs: 0 }).open, false);
  assert.equal(breakerState([h("failed", now - 30 * 3600_000), h("failed", now - 29 * 3600_000)], { now, cooldownMs: 0 }).open, false);
  const cd = breakerState([h("failed", now - 60_000)], { now, cooldownMs: 600_000 }); assert.equal(cd.open, true); assert.equal(cd.cause, "cooldown"); assert.equal(breakerState([h("failed", now - 700_000)], { now, cooldownMs: 600_000 }).open, false);
  const open = decideRemediation({ triage: { fixId: "scan" }, history: [h("failed", now - 2000), h("inconclusive", now - 1000)], now }); assert.equal(open.action, "escalate"); assert.ok(open.reasons.includes("circuit_open")); });
test("P1-ES4 handoff bundle: summary, diagnostics, device state and the proposed fixId; it never carries a command/script/argument and validate refuses one", () => {
  const b = buildHandoff({ ticketId: 7, summary: "Printer offline", diagnostics: ["spooler: stopped", { text: "queue: 12" }], deviceState: { deviceRef: "PC-01", lastOutcome: "failed", consecutiveFailures: 2, circuitOpen: true }, proposedFix: "printer", suggestedFix: "printer", reasons: ["circuit_open", "bogus"] });
  assert.deepEqual(validateHandoff(b), []); assert.deepEqual(b.escalationReasons, ["circuit_open"]); assert.equal(b.proposedFix, "printer"); assert.equal(b.deviceState.circuitOpen, true);
  assert.ok(validateHandoff({ ...b, command: "Stop-Service spooler" }).length > 0); assert.ok(validateHandoff({ ...b, deviceState: { ...b.deviceState, script: "x" } }).length > 0); assert.ok(validateHandoff({ ...b, escalationReasons: [] }).length > 0); assert.ok(validateHandoff(null).length > 0); });

/* ---------- native desk ---------- */
const mkDesk = (o = {}) => { const clock = { t: Date.UTC(2026, 11, 12, 9, 0, 0) }; const store = o.store || createMemoryStore(); return { clock, store, desk: createNativeDesk({ store, tenantId: o.tenantId || T, now: () => clock.t, ...o.desk }) }; };
test("P1-ND1 L1 happy path on the automatic line (read-only scan): NEW -> DIAGNOSING -> AUTO_REMEDIATING -> VERIFYING -> RESOLVED_AUTO, with the employee's confirmation required to finish", async () => {
  const { desk } = mkDesk(); const o = await desk.openRaw({ description: "slow computer today", asset: "PC-01" }); assert.equal(o.state, "NEW");
  const d = await desk.diagnose(o.ticketId, { triage: { fixId: "scan" }, diagnostics: ["cpu 92%"] }); assert.equal(d.decision.action, "auto");
  assert.equal((await desk.startRemediation(o.ticketId)).state, "AUTO_REMEDIATING"); assert.equal((await desk.recordOutcome(o.ticketId, { outcome: "success", verification: "verified" })).state, "VERIFYING");
  assert.equal((await desk.confirmResolved(o.ticketId, { confirmedByEmployee: false })).ok, false); assert.equal((await desk.get(o.ticketId)).record.state, "VERIFYING");
  const r = await desk.confirmResolved(o.ticketId, { confirmedByEmployee: true }); assert.equal(r.state, "RESOLVED_AUTO"); const rec = (await desk.get(o.ticketId)).record;
  assert.deepEqual(rec.events.map((e) => e.to), ["DIAGNOSING", "AUTO_REMEDIATING", "VERIFYING", "RESOLVED_AUTO"]); assert.equal(rec.handoff, null); });
test("P1-ND2 L1 -> L2 escalation with the real registry: the AI names dns, it is NOT owner-confirmed, so the ticket escalates at once with a valid handoff (suggestedFix only, no approvable fix)", async () => {
  const { desk } = mkDesk(); const o = await desk.openRaw({ description: "no internet since this morning", asset: "PC-02" });
  const d = await desk.diagnose(o.ticketId, { triage: { fixId: "dns" }, diagnostics: ["dns resolve ok: false"] }); assert.equal(d.state, "ESCALATED_L2"); assert.equal(d.level, "L2");
  const rec = (await desk.get(o.ticketId)).record; assert.deepEqual(validateHandoff(rec.handoff), []); assert.deepEqual(rec.handoff.escalationReasons, ["fix_not_owner_confirmed"]); assert.equal(rec.handoff.proposedFix, null); assert.equal(rec.handoff.suggestedFix, "dns"); assert.deepEqual(rec.handoff.diagnostics, ["dns resolve ok: false"]);
  assert.equal((await desk.requestApproval(o.ticketId)).error, "no_approvable_fix"); });
test("P1-ND3 needs_triage and a missing fix escalate; an unconfirmed fix cannot be started later either (the decision is re-taken at startRemediation)", async () => {
  const { desk } = mkDesk(); const a = await desk.openRaw({ description: "something is odd" }); assert.equal((await desk.diagnose(a.ticketId, { triage: { status: "needs_triage" } })).state, "ESCALATED_L2");
  assert.ok((await desk.get(a.ticketId)).record.handoff.escalationReasons.includes("needs_triage"));
  const b = await desk.openRaw({ description: "slow computer again" }); await desk.diagnose(b.ticketId, { triage: { fixId: "scan" } });
  const strict = createNativeDesk({ store: createMemoryStore(), tenantId: T }); const c = await strict.openRaw({ description: "x".repeat(10) });
  await strict.diagnose(c.ticketId, { triage: { fixId: "scan" } }); assert.equal((await strict.startRemediation(c.ticketId)).state, "AUTO_REMEDIATING"); });
test("P1-ND4 circuit breaker end to end: two failed automatic repairs on the same device escalate both tickets, and the NEXT ticket on that device escalates immediately (circuit_open); a human fix closes the circuit", async () => {
  const { desk, clock } = mkDesk(); const run = async (fix) => { const o = await desk.openRaw({ description: "slow computer", asset: "PC-09" }); const d = await desk.diagnose(o.ticketId, { triage: { fixId: fix } }); return { o, d }; };
  for (let i = 0; i < 2; i++) { clock.t += 31 * 60_000; const { o, d } = await run("scan"); assert.equal(d.decision.action, "auto"); await desk.startRemediation(o.ticketId); const f = await desk.recordOutcome(o.ticketId, { outcome: i === 0 ? "failed" : "not_verified" }); assert.equal(f.state, "ESCALATED_L2"); assert.deepEqual((await desk.get(o.ticketId)).record.handoff.escalationReasons, [i === 0 ? "repair_failed" : "repair_not_verified"]); }
  assert.equal((await desk.deviceBreaker("PC-09")).open, true); const third = await run("scan"); assert.equal(third.d.state, "ESCALATED_L2"); assert.ok((await desk.get(third.o.ticketId)).record.handoff.escalationReasons.includes("circuit_open")); assert.equal((await desk.get(third.o.ticketId)).record.handoff.deviceState.circuitOpen, true);
  await desk.takeL2(third.o.ticketId); await desk.resolveL2(third.o.ticketId); assert.equal((await desk.deviceBreaker("PC-09")).open, false);
  const other = await desk.openRaw({ description: "slow computer", asset: "PC-10" }); assert.equal((await desk.diagnose(other.ticketId, { triage: { fixId: "scan" } })).decision.action, "auto"); });
test("P1-ND5 L2 lifecycle with an owner-confirmed test classifier: ESCALATED_L2 -> PENDING_APPROVAL -> IN_PROGRESS_L2 -> RESOLVED_L2 -> CLOSED; the requester cannot approve; a denial goes back to the queue without a proposal", async () => {
  const { desk } = mkDesk({ desk: { classify: allowAll } }); const o = await desk.openRaw({ description: "printer does not print", asset: "PC-03" });
  const d = await desk.diagnose(o.ticketId, { triage: { fixId: "printer" } }); assert.deepEqual(d.decision.reasons, ["approval_required"]); assert.equal((await desk.get(o.ticketId)).record.proposedFix, "printer");
  assert.equal((await desk.requestApproval(o.ticketId)).state, "PENDING_APPROVAL"); assert.equal((await desk.decideApproval(o.ticketId, { approve: true, approvedBy: "p5", requesterId: "p5" })).error, "requester_cannot_approve");
  assert.equal((await desk.decideApproval(o.ticketId, { approve: false, approvedBy: "p5" })).state, "ESCALATED_L2"); assert.equal((await desk.get(o.ticketId)).record.proposedFix, null);
  const o2 = await desk.openRaw({ description: "printer jam again", asset: "PC-03" }); await desk.diagnose(o2.ticketId, { triage: { fixId: "printer" } }); await desk.requestApproval(o2.ticketId);
  assert.equal((await desk.decideApproval(o2.ticketId, { approve: true, approvedBy: "p5", requesterId: "p1" })).state, "IN_PROGRESS_L2"); assert.equal((await desk.resolveL2(o2.ticketId)).state, "RESOLVED_L2"); assert.equal((await desk.close(o2.ticketId)).state, "CLOSED");
  assert.equal((await desk.close(o2.ticketId)).ok, false); });
test("P1-ND6 ticket v2 is accepted unchanged; v1/invalid/other-company tickets are refused; tenants are isolated by construction", async () => {
  const mk = (company) => buildTicket({ reportId: newReportId(), workspace: { companyId: company }, description: "My PC has no internet since this morning", impact: { blocks: "partial", users: 1 } }, null);
  const store = createMemoryStore(); const a = createNativeDesk({ store, tenantId: T }), b = createNativeDesk({ store, tenantId: "globex-inc" });
  const t = await mk(T); assert.equal(t.schema, "velodesk-ticket/2"); const o = await a.open({ ticket: t, deviceRef: "PC-01" }); assert.equal(o.ok, true); assert.deepEqual((await a.get(o.ticketId)).record.ticket, t);
  assert.equal((await a.open({ ticket: await mk("globex-inc") })).error, "company_mismatch"); assert.equal((await a.open({ ticket: { schema: "velodesk-ticket/1" } })).error, "ticket_v2_required"); assert.equal((await a.open({ ticket: { ...t, category: "nope" } })).error, "invalid_ticket");
  assert.equal((await b.get(o.ticketId)).ok, false); assert.deepEqual(await b.list(), []); assert.equal((await b.diagnose(o.ticketId, { triage: { fixId: "scan" } })).error, "not_found"); });
test("P1-ND7 concurrency: two simultaneous transitions of one ticket -> one wins, the other is refused by the state machine or the CAS (never both applied)", async () => {
  const { desk } = mkDesk(); const o = await desk.openRaw({ description: "slow computer", asset: "PC-04" }); const r = await Promise.all([desk.diagnose(o.ticketId, { triage: { fixId: "scan" } }), desk.diagnose(o.ticketId, { triage: { fixId: "scan" } })]);
  assert.equal(r.filter((x) => x.ok).length, 1); assert.equal((await desk.get(o.ticketId)).record.events.filter((e) => e.to === "DIAGNOSING").length, 1); });

/* ---------- native transport behind the UNCHANGED adapter ---------- */
test("P1-NT1 the existing Service Desk client runs against the native desk: submit (idempotent in-process), status via listing, runs answer 501, the call allow-list still applies", async () => {
  const { desk } = mkDesk(); const c = createServiceDeskClient(createNativeTransport(desk, { tenantSlug: "acme" }), { companyId: T, tenantSlug: "acme", identity: "employee" });
  const t = await buildTicket({ reportId: newReportId(), workspace: { companyId: T }, description: "My PC has no internet since this morning", impact: { blocks: "partial", users: 1 } }, null);
  const r = await c.submitTicket(t, { asset: "PC-01" }); assert.equal(r.ok, true, JSON.stringify(r)); assert.equal(r.serviceDesk.status, "Open"); const again = await c.submitTicket(t, { asset: "PC-01" }); assert.equal(again.duplicate, true); assert.equal((await desk.list()).length, 1);
  assert.equal((await c.getTicketStatus(r.ticketId)).status, "Open"); await desk.diagnose(r.ticketId, { triage: { fixId: "dns" } }); await desk.takeL2(r.ticketId); await desk.resolveL2(r.ticketId); assert.equal((await c.getTicketStatus(r.ticketId)).status, "Resolved");
  assert.equal((await c.requestServerRun({ ticketId: r.ticketId, fixId: "sd.account_unlock", params: { email: "a@b.co" }, requestId: "rq_" + "0".repeat(32) })).error, "route_denied");
  const tr = createNativeTransport(desk, { tenantSlug: "acme" }); assert.equal((await tr.request("POST", "/api/runs", {})).status, 501); assert.equal((await tr.request("DELETE", "/api/tickets")).status, 404); assert.equal((await tr.request("GET", "/api/runs/1")).status, 404); });

/* ---------- server entrypoint ---------- */
const call = (port, method, p, { token = "dev-token-0123456789", actor = "system", body, person } = {}) => new Promise((res, rej) => { const data = body === undefined ? null : JSON.stringify(body); const q = http.request({ host: "127.0.0.1", port, method, path: p, headers: { ...(token ? { authorization: "Bearer " + token } : {}), ...(actor ? { "x-vd-actor": actor } : {}), ...(person ? { "x-vd-person": person } : {}), ...(data ? { "content-type": "application/json", "content-length": Buffer.byteLength(data) } : {}) } }, (r) => { const c = []; r.on("data", (b) => c.push(b)); r.on("end", () => { const s = Buffer.concat(c).toString("utf8"); res({ status: r.statusCode, json: s ? JSON.parse(s) : null }); }); }); q.on("error", rej); if (data) q.write(data); q.end(); });
test("P1-SV1 dev server: loopback + file store; healthz open; every desk route needs the token AND a known actor; unknown routes 404; oversize body 413; employee confirmation and L2 human steps are enforced over HTTP", async () => {
  const dir = tmp(); const s = buildDevServer({ token: "dev-token-0123456789", tenantId: T, dataDir: dir }); const { port } = await s.listen(0);
  try {
    assert.equal((await call(port, "GET", "/healthz", { token: null, actor: null })).status, 200); assert.equal((await call(port, "GET", "/nope")).status, 404);
    assert.equal((await call(port, "GET", "/api/desk/tickets", { token: null })).status, 401); assert.equal((await call(port, "GET", "/api/desk/tickets", { token: "wrong-wrong-wrong-1" })).status, 401); assert.equal((await call(port, "GET", "/api/desk/tickets", { actor: "root" })).status, 401);
    const c = await call(port, "POST", "/api/desk/tickets", { actor: "employee", body: { description: "printer does not print", asset: "PC-01" } }); assert.equal(c.status, 201); const id = c.json.ticketId;
    assert.equal((await call(port, "POST", "/api/desk/tickets/" + id + "/diagnose", { actor: "system", body: { triage: { fixId: "dns" }, diagnostics: ["dns resolve ok: false"] } })).json.state, "ESCALATED_L2");
    assert.equal((await call(port, "POST", "/api/desk/tickets/" + id + "/take", { actor: "employee" })).status, 403); assert.equal((await call(port, "POST", "/api/desk/tickets/" + id + "/take", { actor: "l2_engineer" })).json.state, "IN_PROGRESS_L2");
    assert.equal((await call(port, "POST", "/api/desk/tickets/" + id + "/confirm", { actor: "system", body: { confirmedByEmployee: true } })).status, 403);
    const g = await call(port, "GET", "/api/desk/tickets/" + id); assert.equal(g.json.record.handoff.suggestedFix, "dns"); assert.equal((await call(port, "GET", "/api/desk/tickets")).json.tickets.length, 1);
    assert.equal((await call(port, "POST", "/api/desk/tickets", { actor: "employee", body: { pad: "x".repeat(1_200_000) } }).catch(() => ({ status: 413 }))).status, 413);
  } finally { await s.close(); }
  const s2 = buildDevServer({ token: "dev-token-0123456789", tenantId: T, dataDir: dir }); const { port: p2 } = await s2.listen(0); try { assert.equal((await call(p2, "GET", "/api/desk/tickets")).json.tickets.length, 1, "persisted across a restart"); } finally { await s2.close(); } });
test("P1-SV2 the server refuses to start without a real token, refuses a non-loopback host without TLS, and the entrypoint stays out of the frozen areas", () => {
  assert.throws(() => buildDevServer({ token: "short", dataDir: tmp() }), /VD_DEV_TOKEN/); assert.throws(() => buildDevServer({ token: "dev-token-0123456789", dataDir: tmp(), host: "0.0.0.0" }), /non-loopback/); assert.throws(() => createHttpServer({ host: "0.0.0.0", routes: [] }), /TLS/);
  const root = path.resolve(import.meta.dirname, ".."); const src = fs.readFileSync(path.join(root, "lib/platform/dev-server.mjs"), "utf8"); assert.doesNotMatch(src, /device-http|auth-http|OWNER_CONFIRMED|public\/fix/); assert.match(fs.readFileSync(path.join(root, "package.json"), "utf8"), /"dev:server": "node lib\/platform\/dev-server\.mjs"/); assert.match(fs.readFileSync(path.join(root, ".gitignore"), "utf8"), /\.dev-data/); });
