/* S4: platform core. Evidence: [simulated] memory store, fake clock, fake AI, stub approval issuer. The pipeline's PROTECTIONS are what is tested (company context, device permission, redaction before AI,
   durable limits, step-up, fail-closed). Real AI provider, real authority/matrix, Windows device channel and Netlify are NOT exercised. The gateway's own logic is covered by ai-gateway.test.mjs. */
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createMemoryStore } from "../lib/store/cas-store.mjs";
import { createEncryptedStore } from "../lib/store/encrypted-store.mjs";
import { scopedStore } from "../lib/store/tenant-store.mjs";
import { createPersonRegistry } from "../lib/authority/persons.mjs";
import { createCompanyRegistry, COMPANY_SCHEMA } from "../lib/authority/companies.mjs";
import { createAuditChain } from "../lib/authority/audit-chain.mjs";
import { createDeviceRegistry } from "../lib/identity/device.mjs";
import { createOwnershipRegistry } from "../lib/identity/device-ownership.mjs";
import { createLimiter } from "../lib/platform/ratelimit.mjs";
import { createPlatformCore, DEFAULT_LIMITS } from "../lib/platform/core.mjs";
import { createAiGateway } from "../lib/business/ai-gateway.mjs";
import { byId } from "../lib/fix/catalog.mjs";
import { newRequestId } from "../lib/business/ids.mjs";
import { generateSigningKey, signBytes, canonicalJson, keyFingerprint } from "../lib/integrity/manifest.mjs";
import { newDeviceKey } from "../lib/integrity/signed-result.mjs";

const OWNER = generateSigningKey(), guid = () => crypto.randomUUID(), MIN = 60_000;
const TEXT = (name = "", host = "") => `${name ? "I am " + name + ", " : ""}my internet is not working, sites don't load but wifi is connected ${host ? "on " + host : ""} mail me at ali.benali@acme-corp.com from 192.168.4.77`;
async function world({ auditOk = true, aiOn = true, limits, redactor, limiterOverride, gwOverride } = {}) {
  const clock = { t: 1_800_000_000_000 }, now = () => clock.t, raw = createMemoryStore(), keys = { k1: crypto.randomBytes(32) }, store = createEncryptedStore({ store: raw, keys, current: "k1" });
  const chain = createAuditChain({ store, now }), events = [], sink = (e) => { events.push(e); chain.sink(e); }, flag = { ok: auditOk }, boot = createPersonRegistry({ store, now, audit: sink });
  const companies = createCompanyRegistry({ store, persons: boot, ownerPublicKeyPem: OWNER.publicKeyPem, now, audit: sink, auditStrict: (e) => chain.append(e) });
  const persons = createPersonRegistry({ store, now, audit: sink, companies }), devices = createDeviceRegistry({ store, now, audit: sink, companies });
  const auditStrict = async (e) => { if (!flag.ok) throw new Error("down"); return chain.append(e); };
  const ownership = createOwnershipRegistry({ store, devices, persons, now, audit: sink, auditStrict });
  const prompts = [], aiCalls = { n: 0 }, ordersSent = [], decisions = [], state = { approval: "pending", failDecide: false, aiThrows: false };
  const ai = async (prompt) => { aiCalls.n++; prompts.push(prompt); if (state.aiThrows) throw new Error("provider down"); return { fixId: "dns", confidence: "high", needsHuman: false, missing: [], rationale: "x", evidence: [{ kind: "confirmed", text: "sites don't load", source: { type: "user_answer", quote: "sites don't load" } }] }; };
  const gateways = new Map(); let seq = 0;
  const gatewayFor = gwOverride || ((t) => { if (!gateways.has(t)) { const issuer = { requestFixApproval: async () => ({ ok: true, approvalId: "ap_" + ++seq }), readApproval: async () => ({ ok: true, approval: { fixId: "dns", command: byId.dns.cmd, state: state.approval } }), issueRunPermit: async () => ({ ok: true, permit: {} }) };
    gateways.set(t, createAiGateway({ ai, companyId: t, issuer, deps: { requirement: () => ({ mode: "require_it_approval", requiredRoles: ["technician"] }), actionStep: (from, to) => ({ ok: true, state: to }) }, ports: { dispatch: async (o) => ordersSent.push(o) }, now })); } return gateways.get(t); });
  const limiter = limiterOverride || createLimiter({ store, now });
  const mk = () => createPlatformCore({ store, persons, ownership, devices, limiter, gatewayFor, redactor, decideApproval: async (d) => { decisions.push(d); return state.failDecide ? { ok: false, reason: "authority_down" } : { ok: true }; }, auditStrict, audit: sink, now, ...(limits ? { limits } : {}) });
  const core = mk();
  const company = async (tenantId) => { const r = { schema: COMPANY_SCHEMA, tenantId, name: tenantId, issuedAt: clock.t - 1000, notAfter: clock.t + 24 * 3600_000, ownerFingerprint: keyFingerprint(OWNER.publicKeyPem), firstLead: { entraObjectId: guid() } }; const c = await companies.create(r, signBytes(canonicalJson(r), OWNER.privateKeyPem)); assert.equal(c.ok, true); if (aiOn) assert.equal((await core.setAiEnabled({ tenantId, actorPersonId: c.firstLeadPersonId, enabled: true })).ok, true); return { tenantId, lead: c.firstLeadPersonId }; };
  const person = async (t, role = "employee", name = "Person") => (await persons.ensurePerson({ tenantId: t, entraObjectId: guid(), role, displayName: name, actor: "admin:setup" })).personId;
  const device = async (t, owner) => { const h = "pc-" + crypto.randomBytes(3).toString("hex"); await devices.addAllowList({ tenantId: t, hostnames: [h], actor: "admin:setup" }); const tok = (await devices.issueEnrollmentToken({ tenantId: t, deviceClass: "managed", actor: "admin:setup" })).token; const id = (await devices.enroll({ token: tok, publicKeyPem: newDeviceKey().publicKeyPem, keyStorage: "tpm", hostname: h, osBuild: "1" })).deviceId; if (owner) { const l = (await persons.get(owner)); const lead = (await store.list("person/")).map((e) => e.value).find((p) => p.tenantId === t && p.role === "lead"); await ownership.bind({ tenantId: t, deviceId: id, personId: owner, actorPersonId: lead.personId }); } return { id, host: h }; };
  const sub = (tenantId, personId, role = "employee", o = {}) => ({ tenantId, personId, role, mfa: true, authTime: clock.t - MIN, ...o });
  return { clock, store, raw, events, flag, persons, ownership, devices, core, mk, company, person, device, sub, prompts, aiCalls, ordersSent, decisions, state, limiter, chain };
}
const submit = (w, subject, deviceId, o = {}) => w.core.submitReport({ subject, deviceId, text: TEXT(), requestId: newRequestId(), ...o });
const reportCount = async (w, t) => (await scopedStore(w.store, t).list("reports/")).length;

test("S4-01 end to end: employee report on OWN device -> redaction -> AI -> approval request -> technician (fresh MFA) approves -> dispatch carries fixId/runId only; the AI never saw personal data", async () => {
  const w = await world(); const A = await w.company("acme-corp"); const emp = await w.person("acme-corp", "employee", "Ali Ben Ali"), tech = await w.person("acme-corp", "technician", "Tech One"); const d = await w.device("acme-corp", emp);
  const r = await submit(w, w.sub("acme-corp", emp), d.id, { text: TEXT("Ali Ben Ali", d.host) }); assert.equal(r.ok, true, JSON.stringify(r)); assert.equal(r.status, "awaiting_approval"); assert.equal(r.aiUsed, true); assert.equal(r.ticketNo, 1);
  assert.equal(w.aiCalls.n, 1); const prompt = w.prompts[0]; for (const pii of ["Ali Ben Ali", "ali.benali", "acme-corp.com", "192.168.4.77", d.host]) assert.ok(!prompt.includes(pii), "the AI prompt must not contain: " + pii); assert.ok(prompt.includes("sites don't load"), "non-vacuity: the useful content reached the AI");
  const stored = (await scopedStore(w.store, "acme-corp").get("reports/" + r.reportId)).value; assert.ok(stored.text.includes("ali.benali@acme-corp.com"), "the technician still sees the original text (encrypted at rest)");
  w.state.approval = "approved"; const ap = await w.core.approve({ subject: w.sub("acme-corp", tech, "technician"), reportId: r.reportId, decision: "approve" }); assert.equal(ap.ok, true, JSON.stringify(ap)); assert.equal(ap.status, "dispatched");
  assert.equal(w.ordersSent.length, 1); assert.deepEqual(Object.keys(w.ordersSent[0]).sort(), ["approvalId", "deviceRef", "fixId", "runId", "schema", "ticketId"]); assert.equal(w.ordersSent[0].deviceRef, d.id); assert.equal(w.decisions[0].approverPersonId, tech);
  assert.equal((await w.core.getReport({ subject: w.sub("acme-corp", emp), reportId: r.reportId })).status, "dispatched"); assert.ok(A);
});
test("S4-02 trusted company context + device permission: another employee's device, another company, an inactive person, unknown device, forged role -> forbidden; nothing stored, no limit consumed, no AI call", async () => {
  const w = await world(); await w.company("acme-corp"); await w.company("globex-inc"); const e1 = await w.person("acme-corp"), e2 = await w.person("acme-corp"), eB = await w.person("globex-inc"); const d1 = await w.device("acme-corp", e1), d2 = await w.device("acme-corp", e2), dB = await w.device("globex-inc", eB);
  const bad = [[w.sub("acme-corp", e1), d2.id, "another employee's device"], [w.sub("acme-corp", e1, "lead"), d2.id, "forged role claim"], [w.sub("globex-inc", e1), d1.id, "person id under another company"], [w.sub("globex-inc", eB), d1.id, "other company's device"], [w.sub("acme-corp", e1), dB.id, "device of another company"], [w.sub("acme-corp", e1), "dv_" + "0".repeat(32), "unknown device"], [w.sub("acme-corp", "pr_" + "0".repeat(32)), d1.id, "unknown person"], [null, d1.id, "no subject"], [{ tenantId: "../x", personId: e1 }, d1.id, "bad tenant"]];
  for (const [s, dev, why] of bad) assert.deepEqual([(await submit(w, s, dev)).error, why], ["forbidden", why]);
  assert.equal(await reportCount(w, "acme-corp"), 0); assert.equal(await reportCount(w, "globex-inc"), 0); assert.equal(w.aiCalls.n, 0); assert.equal((await w.store.list("t/acme-corp/rl/")).length + (await w.store.list("rl/")).length, 0, "refusals consumed no quota");
  assert.equal((await submit(w, w.sub("acme-corp", e1), d1.id)).ok, true, "non-vacuity: the legitimate owner is accepted");
  await w.persons.disable({ personId: e2, actor: "admin:setup", reason: "left" }); assert.equal((await submit(w, w.sub("acme-corp", e2), d2.id)).error, "forbidden", "disabled person");
  assert.ok(w.events.some((e) => e.type === "device_access_refused"));
});
test("S4-03 AI is OFF by default per company; only the company's lead can turn it on (audited); with it off no AI call and no redaction work is needed — a human gets the case", async () => {
  const w = await world({ aiOn: false }); const A = await w.company("acme-corp"); const emp = await w.person("acme-corp"), tech = await w.person("acme-corp", "technician"), d = await w.device("acme-corp", emp);
  const r = await submit(w, w.sub("acme-corp", emp), d.id); assert.deepEqual([r.ok, r.status, r.reason, r.aiUsed], [true, "needs_technician", "ai_disabled", false]); assert.equal(w.aiCalls.n, 0);
  for (const who of [emp, tech]) assert.equal((await w.core.setAiEnabled({ tenantId: "acme-corp", actorPersonId: who, enabled: true })).error, "forbidden"); w.flag.ok = false; assert.equal((await w.core.setAiEnabled({ tenantId: "acme-corp", actorPersonId: A.lead, enabled: true })).error, "unavailable"); w.flag.ok = true;
  assert.equal((await submit(w, w.sub("acme-corp", emp), d.id)).reason, "ai_disabled", "refusals did not enable it"); assert.equal((await w.core.setAiEnabled({ tenantId: "acme-corp", actorPersonId: A.lead, enabled: true })).ok, true); assert.equal((await submit(w, w.sub("acme-corp", emp), d.id)).aiUsed, true);
  await w.company("globex-inc"); const eB = await w.person("globex-inc"), dB = await w.device("globex-inc", eB); assert.equal((await submit(w, w.sub("globex-inc", eB), dB.id)).reason, "ai_disabled", "another company stays off");
});
test("S4-04 redaction is mandatory and fail-closed: a failing/throwing/garbage redactor means the AI is NEVER called and a human gets the case", async () => {
  for (const [name, redactor] of [["not ok", () => ({ ok: false, reason: "x" })], ["throws", () => { throw new Error("boom"); }], ["returns nothing", () => undefined], ["returns non-text", () => ({ ok: true, text: 5 })]]) {
    const w = await world({ redactor }); await w.company("acme-corp"); const emp = await w.person("acme-corp"), d = await w.device("acme-corp", emp); const r = await submit(w, w.sub("acme-corp", emp), d.id);
    assert.deepEqual([r.ok, r.status, r.reason, r.aiUsed], [true, "needs_technician", "redaction_failed", false], name); assert.equal(w.aiCalls.n, 0, name);
  }
  const w = await world(); await w.company("acme-corp"); const emp = await w.person("acme-corp", "employee", "Sami Trabelsi"), d = await w.device("acme-corp", emp);
  const r = await submit(w, w.sub("acme-corp", emp), d.id, { text: "my printer fails, password: hunter2 token abcdefghijklmnopqrstuvwxyz0123456789ABCD \\\\fileserver\\hr contact sami.t@x.org 00:1A:2B:3C:4D:5E", answers: ["call +216 98 123 456", "my name is Sami Trabelsi"] }); assert.equal(r.ok, true);
  for (const leak of ["hunter2", "abcdefghijklmnopqrstuvwxyz", "fileserver", "sami.t@x.org", "00:1A:2B", "+216 98", "Sami Trabelsi"]) assert.ok(!w.prompts.join("\n").includes(leak), "leaked: " + leak);
});
test("S4-05 DURABLE limits (BIZ-003): 40 parallel reports by one employee -> exactly 10 accepted; a NEW core instance on the same store still refuses; others unaffected; window reopens; duplicates cost nothing", async () => {
  const w = await world(); await w.company("acme-corp"); const e1 = await w.person("acme-corp"), e2 = await w.person("acme-corp"), d1 = await w.device("acme-corp", e1), d2 = await w.device("acme-corp", e2);
  const rs = await Promise.all(Array.from({ length: 40 }, () => submit(w, w.sub("acme-corp", e1), d1.id))); assert.equal(rs.filter((r) => r.ok).length, DEFAULT_LIMITS.personPerHour); assert.ok(rs.filter((r) => !r.ok).every((r) => r.error === "rate_limited" && r.retryAfterMs > 0));
  assert.equal(await reportCount(w, "acme-corp"), 10, "refused requests stored nothing"); assert.equal(new Set(rs.filter((r) => r.ok).map((r) => r.ticketNo)).size, 10, "unique ticket numbers under parallel load");
  const restarted = w.mk(); assert.equal((await restarted.submitReport({ subject: w.sub("acme-corp", e1), deviceId: d1.id, text: TEXT(), requestId: newRequestId() })).error, "rate_limited", "a restart does not reset the limit");
  assert.equal((await submit(w, w.sub("acme-corp", e2), d2.id)).ok, true, "another employee is unaffected"); w.clock.t += 61 * MIN; assert.equal((await submit(w, w.sub("acme-corp", e1), d1.id)).ok, true, "the hourly window reopens");
  const dupId = newRequestId(); const a = await submit(w, w.sub("acme-corp", e2), d2.id, { requestId: dupId }); const b = await submit(w, w.sub("acme-corp", e2), d2.id, { requestId: dupId }); assert.equal(b.duplicate, true); assert.equal(b.reportId, a.reportId);
  const day = await world(); await day.company("acme-corp"); const x = await day.person("acme-corp"), dx = await day.device("acme-corp", x); let ok = 0; for (let h = 0; h < 8; h++) { for (let i = 0; i < 10; i++) if ((await submit(day, day.sub("acme-corp", x), dx.id)).ok) ok++; day.clock.t += 61 * MIN; } assert.equal(ok, DEFAULT_LIMITS.personPerDay, "the daily cap holds across hourly windows");
});
test("S4-06 tenant and AI budgets: the tenant daily cap refuses; the AI budget (tenant + global across companies) hands the case to a human instead of calling the AI", async () => {
  const w = await world({ limits: { personPerHour: 100, personPerDay: 100, tenantPerDay: 6, aiTenantPerDay: 2, aiGlobalPerDay: 3 } }); await w.company("acme-corp"); await w.company("globex-inc"); const a = await w.person("acme-corp"), b = await w.person("globex-inc"), da = await w.device("acme-corp", a), db = await w.device("globex-inc", b);
  const rs = []; for (let i = 0; i < 3; i++) rs.push(await submit(w, w.sub("acme-corp", a), da.id)); assert.deepEqual(rs.map((r) => r.aiUsed), [true, true, false]); assert.equal(rs[2].reason, "ai_budget_exhausted"); assert.equal(w.aiCalls.n, 2);
  assert.equal((await submit(w, w.sub("globex-inc", b), db.id)).aiUsed, true, "globex's own budget still has room (global 3rd)"); assert.equal((await submit(w, w.sub("globex-inc", b), db.id)).reason, "ai_budget_exhausted", "global ceiling reached across companies"); assert.equal(w.aiCalls.n, 3);
  for (let i = 0; i < 3; i++) await submit(w, w.sub("acme-corp", a), da.id); assert.equal((await submit(w, w.sub("acme-corp", a), da.id)).error, "rate_limited", "tenant daily cap"); assert.equal((await submit(w, w.sub("globex-inc", b), db.id)).ok, true, "the other company is not blocked by acme's cap");
});
test("S4-07 fail closed when protections are down: audit, limiter, store, gateway, AI provider", async () => {
  let w = await world(); await w.company("acme-corp"); let e = await w.person("acme-corp"), d = await w.device("acme-corp", e); w.flag.ok = false; assert.equal((await submit(w, w.sub("acme-corp", e), d.id)).error, "unavailable"); assert.equal(await reportCount(w, "acme-corp"), 0, "no durable audit -> nothing stored"); assert.equal(w.aiCalls.n, 0);
  const broken = { hit: async () => { throw new Error("store down"); } }; w = await world({ limiterOverride: broken }); await w.company("acme-corp"); e = await w.person("acme-corp"); d = await w.device("acme-corp", e); assert.equal((await submit(w, w.sub("acme-corp", e), d.id)).error, "unavailable"); assert.equal(await reportCount(w, "acme-corp"), 0); assert.equal(w.aiCalls.n, 0);
  const contended = { hit: async () => ({ ok: false, retryAfterMs: 1000 }) }; w = await world({ limiterOverride: contended }); await w.company("acme-corp"); e = await w.person("acme-corp"); d = await w.device("acme-corp", e); assert.equal((await submit(w, w.sub("acme-corp", e), d.id)).error, "rate_limited", "contention refuses, never lets through");
  w = await world({ gwOverride: () => null }); await w.company("acme-corp"); e = await w.person("acme-corp"); d = await w.device("acme-corp", e); assert.equal((await submit(w, w.sub("acme-corp", e), d.id)).reason, "ai_unavailable");
  w = await world({ gwOverride: () => { throw new Error("x"); } }); await w.company("acme-corp"); e = await w.person("acme-corp"); d = await w.device("acme-corp", e); assert.equal((await submit(w, w.sub("acme-corp", e), d.id)).reason, "ai_unavailable");
  w = await world({ gwOverride: () => ({ propose: async () => { throw new Error("x"); } }) }); await w.company("acme-corp"); e = await w.person("acme-corp"); d = await w.device("acme-corp", e); assert.equal((await submit(w, w.sub("acme-corp", e), d.id)).reason, "gateway_error");
  w = await world(); await w.company("acme-corp"); e = await w.person("acme-corp"); d = await w.device("acme-corp", e); w.state.aiThrows = true; const r = await submit(w, w.sub("acme-corp", e), d.id); assert.deepEqual([r.ok, r.status], [true, "needs_technician"], "AI provider down: a human gets the case, the employee is not left hanging");
  w = await world(); await w.company("acme-corp"); e = await w.person("acme-corp"); d = await w.device("acme-corp", e); const kill = w.store.putIfNew; w.store.putIfNew = async (k, v) => { if (String(k).includes("/reports/")) throw new Error("disk"); return kill.call(w.store, k, v); }; assert.equal((await submit(w, w.sub("acme-corp", e), d.id)).error, "unavailable"); assert.equal(w.aiCalls.n, 0, "a failed record write never proceeds to the AI");
});
test("S4-08 approval: staff of the SAME company only, FRESH MFA (step-up), never the requester, audited first; every refusal leaves the report waiting and calls no authority", async () => {
  const w = await world(); await w.company("acme-corp"); await w.company("globex-inc"); const emp = await w.person("acme-corp"), tech = await w.person("acme-corp", "technician"), techB = await w.person("globex-inc", "technician"), d = await w.device("acme-corp", emp);
  const r = await submit(w, w.sub("acme-corp", emp), d.id); assert.equal(r.status, "awaiting_approval"); const go = (sub, id = r.reportId, decision = "approve") => w.core.approve({ subject: sub, reportId: id, decision }); w.state.approval = "approved";
  assert.equal((await go(w.sub("acme-corp", emp))).error, "forbidden", "employee"); assert.equal((await go(w.sub("acme-corp", emp, "lead"))).error, "forbidden", "forged role");
  assert.equal((await go(w.sub("acme-corp", tech, "technician", { mfa: false }))).error, "step_up_required"); assert.equal((await go(w.sub("acme-corp", tech, "technician", { authTime: null }))).error, "step_up_required"); assert.equal((await go(w.sub("acme-corp", tech, "technician", { authTime: w.clock.t - 16 * MIN }))).error, "step_up_required", "stale MFA"); assert.equal((await go(w.sub("acme-corp", tech, "technician", { authTime: w.clock.t + 10 * MIN }))).error, "step_up_required", "future auth_time");
  assert.notEqual((await go(w.sub("globex-inc", techB, "technician"))).ok, true, "another company's technician"); assert.equal((await go(w.sub("globex-inc", techB, "technician"))).error, "not_found", "the other company cannot even see that the report exists");
  assert.equal(w.decisions.length, 0, "no refusal reached the authority"); assert.equal((await w.core.getReport({ subject: w.sub("acme-corp", tech, "technician"), reportId: r.reportId })).status, "awaiting_approval");
  w.flag.ok = false; assert.equal((await go(w.sub("acme-corp", tech, "technician"))).error, "unavailable"); assert.equal(w.decisions.length, 0, "no durable audit, no decision"); w.flag.ok = true;
  w.state.failDecide = true; assert.equal((await go(w.sub("acme-corp", tech, "technician"))).error, "decision_refused"); w.state.failDecide = false;
  const ok = await go(w.sub("acme-corp", tech, "technician")); assert.equal(ok.status, "dispatched"); assert.equal((await go(w.sub("acme-corp", tech, "technician"))).error, "not_awaiting_approval", "a second approval of the same report is refused");
  const r2 = await submit(w, w.sub("acme-corp", emp), d.id); w.state.approval = "denied"; const den = await go(w.sub("acme-corp", tech, "technician"), r2.reportId, "deny"); assert.equal(den.status, "needs_technician"); assert.equal(w.ordersSent.length, 1, "a denied request dispatches nothing");
});
test("S4-09 a technician cannot approve a request they made themselves", async () => {
  const w = await world(); await w.company("acme-corp"); const tech = await w.person("acme-corp", "technician"), tech2 = await w.person("acme-corp", "technician"); const d = await w.device("acme-corp", null);
  const stored = scopedStore(w.store, "acme-corp"); const reportId = "rp_" + "a".repeat(32); await stored.putIfNew("reports/" + reportId, { reportId, ticketNo: 1, personId: tech, deviceId: d.id, createdAt: w.clock.t, status: "awaiting_approval", gatewayCaseId: "gc_x", approvalId: "ap_x" });
  assert.equal((await w.core.approve({ subject: w.sub("acme-corp", tech, "technician"), reportId, decision: "approve" })).why, "requester_cannot_approve_own_request"); assert.equal(w.decisions.length, 0);
  assert.equal((await w.core.approve({ subject: w.sub("acme-corp", tech2, "technician"), reportId, decision: "approve" })).error === "forbidden", false, "a different technician passes this check");
});
test("S4-10 report visibility: an employee sees only their own (others look non-existent), staff see their company's, other companies see nothing; parallel duplicates create one report", async () => {
  const w = await world(); await w.company("acme-corp"); await w.company("globex-inc"); const e1 = await w.person("acme-corp"), e2 = await w.person("acme-corp"), tech = await w.person("acme-corp", "technician"), tB = await w.person("globex-inc", "technician"), d1 = await w.device("acme-corp", e1);
  const r = await submit(w, w.sub("acme-corp", e1), d1.id); const get = (s, id = r.reportId) => w.core.getReport({ subject: s, reportId: id });
  assert.equal((await get(w.sub("acme-corp", e1))).ok, true); assert.equal((await get(w.sub("acme-corp", tech, "technician"))).ok, true); const other = await get(w.sub("acme-corp", e2)), ghost = await get(w.sub("acme-corp", e2), "rp_" + "b".repeat(32)); assert.deepEqual(other, ghost, "same answer as a report that does not exist"); assert.equal((await get(w.sub("globex-inc", tB, "technician"))).error, "not_found"); assert.equal((await get(w.sub("acme-corp", e1), "../x")).error, "not_found");
  assert.ok(!("text" in (await get(w.sub("acme-corp", e1)))), "the view carries no raw text/answers");
  const id = newRequestId(); const ps = await Promise.all(Array.from({ length: 10 }, () => submit(w, w.sub("acme-corp", e1), d1.id, { requestId: id }))); assert.equal(new Set(ps.filter((x) => x.ok).map((x) => x.reportId)).size, 1, "one report for one request id");
});
