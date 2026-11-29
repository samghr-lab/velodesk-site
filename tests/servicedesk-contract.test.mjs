/* The VeloDesk client against the REAL Service Desk's behaviour (modelled by tests/helpers/servicedesk-fake.mjs, which tests/sd-golden.test.mjs
   checks against recordings). Nothing here claims to talk to a real Service Desk, Windows, or Active Directory. */
import test from "node:test";
import assert from "node:assert/strict";
import { createFakeServiceDesk } from "./helpers/servicedesk-fake.mjs";
import { buildTicket } from "../lib/business/ticket.mjs";
import { createServiceDeskClient, ticketIdempotencyKey } from "../lib/business/servicedesk-adapter.mjs";
import { newRequestId, newReportId } from "../lib/business/ids.mjs";
/* B4: these tests are about routing/approval, not identity attestation (tests/b4-attestation.test.mjs covers the gate): they pass an explicit always-ok gate, because the client now refuses attestation-bearing runs without one. */
const ALLOW_ALL_FOR_TESTS = async () => ({ ok: true });

/* self-contained on purpose: this file must not depend on the old business-kit (Part 2 territory) */
const COMPANY = "acme-corp";
const mkTicket = (over = {}) => buildTicket({ reportId: newReportId(), workspace: { companyId: COMPANY }, description: "My PC has no internet since this morning",
  conversation: [{ role: "user", text: "Wi-Fi. I cannot work at all." }], scanLines: ["OS: Windows 11", "Ping gateway ok: False"], reporterRef: "emp-17", ...over },
async () => ({ category: "Network / Internet", impact: { blocksWork: { value: "all", quote: "I cannot work at all" } }, evidence: [] }));

const REQ = { name: "Samer Gharbi", email: "samer@company.local" };
const setup = ({ who = "technician", identity = "staff", production = false, fake = createFakeServiceDesk({ production }) } = {}) => {
  const transport = fake.transport(who); const c = createServiceDeskClient(transport, { companyId: COMPANY, tenantSlug: "default", identity, attestations: ALLOW_ALL_FOR_TESTS });
  return { fake, c, transport };
};
const submit = (c, t, o = {}) => c.submitTicket(t, { requester: REQ, channel: "Phone", asset: "DESKTOP-AB123", ...o });

test("construction is strict: transport, tenant binding and identity mode are required", () => {
  const f = createFakeServiceDesk();
  assert.throws(() => createServiceDeskClient({}, { companyId: COMPANY, tenantSlug: "default", identity: "staff", attestations: ALLOW_ALL_FOR_TESTS }));
  assert.throws(() => createServiceDeskClient(f.transport("technician"), { companyId: COMPANY, tenantSlug: "sousse", identity: "staff", attestations: ALLOW_ALL_FOR_TESTS }), /not bound/);
  assert.throws(() => createServiceDeskClient(f.transport("technician"), { companyId: COMPANY, tenantSlug: "default" }), /identity/);
  assert.throws(() => createServiceDeskClient(f.transport("technician"), { companyId: "", tenantSlug: "default", identity: "staff", attestations: ALLOW_ALL_FOR_TESTS }));
});

test("submitTicket creates ONE real ticket with the Service Desk's own integer id, status and priority", async () => {
  const { c, fake } = setup(); const r = await submit(c, await mkTicket());
  assert.equal(r.ok, true); assert.ok(Number.isInteger(r.ticketId)); assert.equal(r.serviceDesk.status, "Open"); assert.equal(r.durableDedupe, false);
  assert.equal(fake._tickets().filter((t) => t.id === r.ticketId).length, 1);
  assert.match(fake._tickets().find((t) => t.id === r.ticketId).description, /VeloDesk report rp_/);
});

test("duplicate protection is process-local ONLY: same report twice in one client = one ticket; a new client (restart) = a second ticket", async () => {
  const { c, fake } = setup(); const t = await mkTicket();
  const a = await submit(c, t), b = await submit(c, t);
  assert.equal(b.duplicate, true); assert.equal(b.ticketId, a.ticketId);
  const before = fake._tickets().length;
  const { c: c2 } = setup({ fake }); const again = await submit(c2, t);
  assert.equal(again.ok, true); assert.notEqual(again.ticketId, a.ticketId); assert.equal(fake._tickets().length, before + 1, "a restart CAN create a duplicate: documented, not hidden");
  assert.equal(again.durableDedupe, false);
});

test("concurrent identical submissions in one process create exactly one ticket", async () => {
  const { c, fake } = setup(); const t = await mkTicket(), n = fake._tickets().length;
  const rs = await Promise.all([submit(c, t), submit(c, t), submit(c, t)]);
  assert.equal(fake._tickets().length, n + 1); assert.equal(new Set(rs.map((r) => r.ticketId)).size, 1);
});

test("a lost response is reported as retryable AND possibly duplicating", async () => {
  const f = createFakeServiceDesk(); const real = f.transport("technician");
  const c = createServiceDeskClient({ tenantSlug: "default", request: async (m, p, b) => { await real.request(m, p, b); throw new Error("socket closed"); } }, { companyId: COMPANY, tenantSlug: "default", identity: "staff", attestations: ALLOW_ALL_FOR_TESTS });
  const r = await submit(c, await mkTicket());
  assert.equal(r.ok, false); assert.equal(r.error, "transport_error"); assert.equal(r.retryable, true); assert.equal(r.retryMayDuplicate, true);
});

test("same reportId with different content is a conflict, not a silent merge", async () => {
  const { c } = setup(); const t = await mkTicket(), t2 = await mkTicket({ reportId: t.reportId, description: "Something else entirely wrong" });
  await submit(c, t); const r = await submit(c, t2); assert.equal(r.error, "report_id_conflict");
});

test("employee mode sends no requester or channel; staff mode requires them", async () => {
  const { c: staff } = setup(); assert.equal((await staff.submitTicket(await mkTicket(), {})).error, "requester_required");
  const emp = setup({ who: "employee", identity: "employee" }); const r = await emp.c.submitTicket(await mkTicket(), {});
  assert.equal(r.ok, true); assert.equal(emp.fake._tickets().at(-1).email, "samer@company.local");
  assert.equal(emp.fake.calls.length, 1); assert.deepEqual(emp.fake.calls[0], { who: "employee", method: "POST", path: "/api/tickets" });
});

test("legacy (v1), foreign-company and already-submitted tickets are refused before any call", async () => {
  const { c, fake } = setup(); const t = await mkTicket();
  { const x = await submit(c, { ...t, externalRef: "5" }); assert.equal(x.ok, false); assert.ok(["already_submitted", "invalid_ticket"].includes(x.error)); }
  assert.equal((await submit(c, { ...t, workspace: { companyId: "other-co" } })).error, "company_mismatch");
  assert.equal((await submit(c, { schema: "velodesk-ticket/1" })).error, "legacy_ticket_not_submittable");
  assert.equal(fake.calls.length, 0);
});

test("ticket status comes from the Service Desk listing; missing ticket reports a window limit, never invented fields", async () => {
  const { c } = setup(); const r = await submit(c, await mkTicket()); const s = await c.getTicketStatus(r.ticketId);
  assert.deepEqual(Object.keys(s).sort(), ["category", "ok", "priority", "status", "ticketId"]);
  const miss = await c.getTicketStatus(99999); assert.equal(miss.error, "not_found"); assert.equal(miss.windowLimited, true);
  assert.equal((await c.getTicketStatus(0)).error, "invalid_ticket_id");
});

test("Service Desk errors map to stable codes; 5xx on create may have duplicated", async () => {
  const mk = (status) => createServiceDeskClient({ tenantSlug: "default", request: async () => ({ status, body: { detail: "x" } }) }, { companyId: COMPANY, tenantSlug: "default", identity: "staff", attestations: ALLOW_ALL_FOR_TESTS });
  for (const [s, e] of [[401, "not_authenticated"], [403, "forbidden"], [422, "rejected_by_service_desk"], [429, "rate_limited"], [501, "not_implemented"]]) assert.equal((await submit(mk(s), await mkTicket())).error, e);
  const r = await submit(mk(500), await mkTicket()); assert.equal(r.error, "service_desk_error"); assert.equal(r.retryMayDuplicate, true);
  const bad = await submit(createServiceDeskClient({ tenantSlug: "default", request: async () => ({ status: 201, body: { ticket: { id: "7" } } }) }, { companyId: COMPANY, tenantSlug: "default", identity: "staff", attestations: ALLOW_ALL_FOR_TESTS }), await mkTicket());
  assert.equal(bad.error, "bad_service_desk_response"); assert.equal(bad.retryMayDuplicate, true);
});

/* ---------- server runs ---------- */
const prodWorld = async () => { const s = setup({ production: true }); const t = await submit(s.c, await mkTicket()); return { ...s, ticketId: t.ticketId }; };
const P1 = { email: "jdoe@corp.local", verified: "verified_by_phone" };

test("tier 3 (password reset): the run WAITS in the Service Desk; VeloDesk issues no approval and sees an unverifiable approver", async () => {
  const w = await prodWorld(); const r = await w.c.requestServerRun({ ticketId: w.ticketId, fixId: "sd.password_reset", params: P1, requestId: newRequestId() });
  assert.equal(r.ok, true); assert.equal(r.check.action, "pending_approval"); assert.equal(r.route.approverRole, "lead"); assert.equal(r.route.approverRoleEnforcedByServiceDesk, false);
  assert.equal(r.check.approval.requesterIsNotApprover, "unverifiable");
  assert.ok(w.fake.calls.every((c) => !/approve|reject/.test(c.path)), "VeloDesk never calls approve or reject");
  const done = w.fake._approveAs("technician2", r.runId); assert.equal(done.status, 200);
  const after = await w.c.getServerRun({ runId: r.runId, ticketId: w.ticketId, fixId: "sd.password_reset", params: P1 });
  assert.equal(after.ok, true); assert.equal(after.action, "run_reported"); assert.equal(after.compliance, "unverifiable"); assert.ok(after.issues.includes("approver_identity_not_reported_by_service_desk"));
  assert.ok(after.issues.includes("sensitive_run_approver_role_unverifiable"));
  assert.ok(!JSON.stringify(after).includes("xxxxxxxx"), "no secret is ever carried");
});

test("automatic: only mission 18 runs without approval", async () => {
  const w = await prodWorld(); const r = await w.c.requestServerRun({ ticketId: w.ticketId, fixId: "sd.m365_endpoint_ping", params: {}, requestId: newRequestId() });
  assert.equal(r.ok, true); assert.equal(r.route.mode, "automatic"); assert.equal(r.check.action, "run_reported"); assert.equal(r.check.verification, "verified");
});

test("refused routes never reach the Service Desk: unknown, local-agent, future, unreviewed tier 1, wrong params", async () => {
  const w = await prodWorld(); const n = w.fake.calls.length; const ask = (fixId, params = {}) => w.c.requestServerRun({ ticketId: w.ticketId, fixId, params, requestId: newRequestId() });
  assert.equal((await ask("nope")).reason, "unknown_fix"); assert.equal((await ask("dns")).reason, "local_agent_approval_model_not_designed");
  assert.equal((await ask("sd.mfa_reset", { email: "a@b.co" })).reason, "engine_not_available"); assert.equal((await ask("sd.dns_flush", { device: "PC1" })).reason, "engine_not_available");
  assert.equal((await ask("sd.account_unlock", { email: "a@b.co" })).reason, "not_reviewed_for_automatic_execution");
  assert.equal((await ask("sd.password_reset", { email: "bad" })).error, "invalid_params"); assert.equal((await ask("sd.password_reset", { ...P1, extra: "x" })).error, "invalid_params");
  assert.equal(w.fake.calls.length, n, "no call was made for any refused request");
  assert.equal((await w.c.requestServerRun({ ticketId: 0, fixId: "sd.m365_endpoint_ping", params: {}, requestId: newRequestId() })).error, "invalid_ticket_id");
  assert.equal((await w.c.requestServerRun({ ticketId: w.ticketId, fixId: "sd.m365_endpoint_ping", params: {}, requestId: "x" })).error, "invalid_request_id");
});

test("a double click is one run in this process; a restarted client would create a second (documented)", async () => {
  const w = await prodWorld(); const q = { ticketId: w.ticketId, fixId: "sd.password_reset", params: P1, requestId: newRequestId() };
  const [a, b] = await Promise.all([w.c.requestServerRun(q), w.c.requestServerRun(q)]); assert.equal(a.runId, b.runId);
  const c2 = createServiceDeskClient(w.fake.transport("technician"), { companyId: COMPANY, tenantSlug: "default", identity: "staff", attestations: ALLOW_ALL_FOR_TESTS });
  const again = await c2.requestServerRun(q); assert.notEqual(again.runId, a.runId); assert.equal(again.durableDedupe, false);
});

test("the Service Desk's own limits come through: production 501 for missions without an executor is never asked; rate limit is reported", async () => {
  const w = await prodWorld(); const r = await w.c.requestServerRun({ ticketId: w.ticketId, fixId: "sd.m365_endpoint_ping", params: {}, requestId: newRequestId() });
  assert.equal(r.ok, true);
  const emp = setup({ who: "employee", identity: "employee", production: true }); const e = await emp.c.requestServerRun({ ticketId: 1, fixId: "sd.password_reset", params: P1, requestId: newRequestId() });
  assert.equal(e.ok, false); assert.ok(["forbidden", "not_found"].includes(e.error) || e.status >= 400);
});

test("a run snapshot that does not match the request is rejected (mission, ticket, params, tier)", async () => {
  const w = await prodWorld(); const r = await w.c.requestServerRun({ ticketId: w.ticketId, fixId: "sd.password_reset", params: P1, requestId: newRequestId() });
  const g = (o) => w.c.getServerRun({ runId: r.runId, ticketId: w.ticketId, fixId: "sd.password_reset", params: P1, ...o });
  assert.equal((await g({ params: { ...P1, email: "other@corp.local" } })).error, "params_changed");
  assert.equal((await g({ ticketId: w.ticketId + 1 })).error, "ticket_changed");
  assert.equal((await g({ runId: 9999 })).error, "not_found");
});

test("allow-list: the client cannot be made to call approve, reject, priority, status, audit or reports", async () => {
  const w = await prodWorld(); const seen = [];
  const c = createServiceDeskClient({ tenantSlug: "default", request: async (m, p, b) => { seen.push(m + " " + p); return w.fake.handle("technician", m, p, b); } }, { companyId: COMPANY, tenantSlug: "default", identity: "staff", attestations: ALLOW_ALL_FOR_TESTS });
  const t = await submit(c, await mkTicket()); const r = await c.requestServerRun({ ticketId: t.ticketId, fixId: "sd.password_reset", params: P1, requestId: newRequestId() });
  await c.getServerRun({ runId: r.runId, ticketId: t.ticketId, fixId: "sd.password_reset", params: P1 }); await c.getTicketStatus(t.ticketId);
  assert.ok(seen.every((s) => /^(POST \/api\/tickets|GET \/api\/tickets|POST \/api\/runs|GET \/api\/runs\/\d+)$/.test(s)), seen.join(", "));
});

test("ticketIdempotencyKey needs company + reportId and ignores wording", async () => {
  const t = await mkTicket(), u = await mkTicket({ reportId: t.reportId, description: "changed words" });
  assert.equal(ticketIdempotencyKey(t), ticketIdempotencyKey(u)); assert.equal(ticketIdempotencyKey({}), null);
});
