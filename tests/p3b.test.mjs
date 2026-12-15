/* Package 3b: mandatory auto gate, probes, three-provider AI settings, employee bot, policy floor, approvals, onboarding, enterprise agent.
   Evidence: [simulated] in-process, memory store, fake providers, fake device facts. PowerShell tests use pwsh 7 on Linux with stubs when present. No network, no Windows, no real model. */
import test from "node:test"; import assert from "node:assert/strict"; import fs from "node:fs"; import path from "node:path"; import os from "node:os"; import crypto from "node:crypto"; import { spawnSync } from "node:child_process";
import { createOrderService } from "../lib/platform/orders.mjs"; import { createRunStart } from "../lib/authority/run-start.mjs"; import { createLimiter } from "../lib/platform/ratelimit.mjs";
import { createNativeDesk } from "../lib/platform/native-desk.mjs"; import { createRunBridge } from "../lib/platform/run-bridge.mjs"; import { createCoordinator } from "../lib/platform/coordinator.mjs";
import { createDeskApi } from "../lib/platform/desk-http.mjs"; import { createDeskApprovals } from "../lib/platform/desk-approval.mjs";
import { createProbeService } from "../lib/platform/probe-service.mjs"; import { createBot, createBotApi } from "../lib/platform/bot-service.mjs";
import { createAiSettings, createAdminApi, maskKey } from "../lib/platform/ai-settings.mjs"; import { createPolicyService, createPolicyApi } from "../lib/platform/policy-service.mjs";
import { createOnboardingApi } from "../lib/platform/onboarding.mjs"; import { composeServer } from "../lib/platform/compose.mjs";
import { openaiProvider, adapterFromEnv, DEFAULT_MODELS } from "../lib/platform/ai-providers.mjs";
import { GUIDE_TEXT, QUESTION_TEXT } from "../lib/platform/guide-texts.mjs";
import { createOwnershipRegistry } from "../lib/identity/device-ownership.mjs"; import { createSessionService } from "../lib/identity/session.mjs";
import { PROBES, PROBE_IDS, sanitizeProbeFacts, probesForRoute, provenDecision } from "../lib/business/probe-contract.mjs";
import { floorViolations } from "../lib/business/policy-floor.mjs"; import { WAVE1_CARDS, ACTION_TO_CARD } from "../lib/business/wave1-cards.mjs";
import { decide } from "../scenario-gym/lib/engine.mjs"; import { TREES } from "../scenario-gym/trees/index.mjs"; import { VERIFY } from "../scenario-gym/verification-map.mjs";
import { world, T, newDeviceKey, guid } from "./helpers/attack-world.mjs";
import { PWSH, PS_ENV } from "./helpers/ps-host.mjs";

const EXEC = newDeviceKey(), ROOT = path.join(import.meta.dirname, "..");
const autoMatrix = { version: 1, default: "APPROVAL_L2", entries: { "fix:dns": "AUTO_L1" } };
const cleared = (fixId) => ({ allowed: true, fixId, sensitivity: "normal", requiredRoles: ["technician", "lead"] }); // TEST ONLY classifier
const openGate = () => ({ card: WAVE1_CARDS.dns, confirmed: { dns: true }, matrix: autoMatrix });
const j = (r) => JSON.parse(r.body);
const gateYes = () => ({ open: true });

async function base({ autoGate = gateYes } = {}) {
  const w = await world(), strict = (e) => w.chain.append(e), limiter = createLimiter({ store: w.store, now: w.now });
  const runStart = createRunStart({ store: w.store, authority: w.authority, devices: w.devices, auditStrict: strict, audit: w.chain.sink, now: w.now });
  const orderDeps = { store: w.store, devices: w.devices, runStart, authority: w.authority, signer: { kid: "x1", privateKeyPem: EXEC.privateKeyPem }, auditStrict: strict, audit: w.chain.sink, limiter, persons: w.persons, now: w.now, confirmed: { dns: true } };
  const orders = createOrderService({ ...orderDeps, autoGate });
  const ownership = createOwnershipRegistry({ store: w.store, devices: w.devices, persons: w.persons, now: w.now, auditStrict: strict });
  assert.equal((await ownership.bind({ tenantId: T, deviceId: w.deviceId, personId: w.P.emp, actorPersonId: w.P.lead1 })).ok, true);
  return { w, strict, limiter, orderDeps, orders, ownership };
}

/* ---------- autoGate ---------- */
test("P3b-AG1 createOrderService refuses to exist without autoGate, and re-checks it at delivery: a gate closed after enqueue stops the run", async () => {
  let open = true; const s = await base({ autoGate: () => ({ open }) });
  for (const bad of [undefined, null, true, { open: true }]) assert.throws(() => createOrderService({ ...s.orderDeps, autoGate: bad }), /autoGate required/);
  await s.orders.setAutoFixes({ tenantId: T, actorPersonId: s.w.P.lead1, fixes: ["dns"] });
  const q = await s.orders.enqueue({ tenantId: T, ticketNo: 7, deviceId: s.w.deviceId, fixId: "dns", requesterRef: s.w.P.emp }); assert.equal(q.category, "automatic");
  open = false;
  const c = await s.orders.claim({ device: (await s.w.devices.getActive(s.w.deviceId)).device }); assert.equal(c.order, null);
  const rec = await s.orders.get(T, q.runId); assert.deepEqual([rec.state, rec.why], ["failed_to_start", "auto_gate_closed"]);
});
test("P3b-AG2 a throwing gate is a closed gate", async () => {
  const s = await base({ autoGate: () => { throw new Error("x"); } }); await s.orders.setAutoFixes({ tenantId: T, actorPersonId: s.w.P.lead1, fixes: ["dns"] });
  assert.equal((await s.orders.enqueue({ tenantId: T, ticketNo: 7, deviceId: s.w.deviceId, fixId: "dns", requesterRef: s.w.P.emp })).reason, "approval_required");
});

/* ---------- AI providers and settings ---------- */
const openaiReply = (obj) => ({ ok: true, json: async () => ({ output: [{ type: "reasoning" }, { type: "message", content: [{ type: "output_text", text: JSON.stringify(obj) }] }] }) });
test("P3b-AI1 OpenAI adapter: Responses API, bearer header, image as data URL, JSON output; defaults are current and overridable", async () => {
  const seen = []; const p = openaiProvider({ apiKey: "sk-test-0123456789abcdef", model: "gpt-6-luna", fetchImpl: async (url, o) => { seen.push({ url, o }); return openaiReply({ ok: 1 }); } });
  assert.deepEqual(await p.generate({ prompt: "Reply JSON", image: { bytes: Buffer.from("x"), mime: "image/png" } }), { ok: 1 });
  const body = JSON.parse(seen[0].o.body); assert.equal(seen[0].url, "https://api.openai.com/v1/responses"); assert.equal(seen[0].o.headers.authorization, "Bearer sk-test-0123456789abcdef");
  assert.equal(body.store, false); assert.equal(body.input[0].content[1].image_url, "data:image/png;base64,eA=="); assert.equal(p.paid, true);
  assert.equal(DEFAULT_MODELS.gemini, "gemini-3.8-flash");
  const demo = adapterFromEnv({ VD_AI_MODE: "DEMO_FREE_AI", VD_AI_DEMO_ACK: "yes", GEMINI_API_KEY: "k", GEMINI_MODEL: "gemini-2.5-flash" }); assert.ok(demo);
  assert.ok(adapterFromEnv({ VD_AI_MODE: "ENTERPRISE_PAID_AI", VD_AI_ENTERPRISE_PROVIDER: "openai", OPENAI_API_KEY: "k" }));
});
const KEYS = { keys: { k1: crypto.randomBytes(32) }, current: "k1" };
const SECRET = "sk-proj-ABCDEFGHIJKLMNOP8f2a";
function aiStack({ fetchImpl } = {}) {
  const calls = [], w = { store: null };
  return async () => {
    const x = await base(); const settings = createAiSettings({ store: x.w.store, ...KEYS, now: x.w.now, fetchImpl: fetchImpl || (async (url, o) => { calls.push({ url, o }); return openaiReply({ ok: true }); }) });
    const owner = x.w.P.lead1, as = { owner: { ok: true, tenantId: T, actor: "it_approver", personId: owner }, lead: { ok: true, tenantId: T, actor: "it_approver", personId: x.w.P.lead2 }, tech: { ok: true, tenantId: T, actor: "l2_engineer", personId: x.w.P.tech1 }, emp: { ok: true, tenantId: T, actor: "employee", personId: x.w.P.emp }, none: { ok: false } };
    const api = createAdminApi({ settings, authorize: async (r) => as[r.as || "none"], ownerPersonIds: [owner], stepUp: async () => true /* TEST ONLY: MFA step-up is covered in p4 */ });
    const call = (who, method, p, body) => api({ as: who, method, path: "/api/admin/ai-settings" + (p || ""), headers: {}, body: body ? JSON.stringify(body) : "" });
    return { x, settings, call, calls };
  };
}
test("P3b-AI2 ai-settings is for the platform owner only: 401 without a session, 403 for leads, technicians and employees, nobody when no owner is configured", async () => {
  const s = await aiStack()();
  for (const [m, p] of [["GET", ""], ["PUT", ""], ["POST", "/test"]]) { assert.equal((await s.call("none", m, p, {})).status, 401); for (const who of ["lead", "tech", "emp"]) assert.equal((await s.call(who, m, p, {})).status, 403, who + m + p); }
  const closed = createAdminApi({ settings: s.settings, authorize: async () => ({ ok: true, tenantId: T, actor: "it_approver", personId: s.x.w.P.lead1 }) });
  assert.equal((await closed({ method: "GET", path: "/api/admin/ai-settings", headers: {} })).status, 403);
  assert.equal((await s.call("owner", "GET")).status, 200);
});
test("P3b-AI3 keys are encrypted at rest, never returned, masked in GET; per-slot provider/model; validation is strict", async () => {
  const s = await aiStack()();
  const put = await s.call("owner", "PUT", "", { mode: "ENTERPRISE_PAID_AI", keys: { openai: { apiKey: SECRET } }, slots: { l1: { provider: "openai" }, l2: { provider: "openai", model: "gpt-6.3-astra" } } });
  assert.equal(put.status, 200, put.body);
  const get = await s.call("owner", "GET"), view = j(get);
  assert.deepEqual([view.providers.openai.hasKey, view.providers.openai.maskedKey], [true, "sk-••••8f2a"]);
  assert.deepEqual([view.slots.l1.model, view.slots.l2.model, view.slots.fallback], ["gpt-6-luna", "gpt-6.3-astra", null]);
  for (const body of [put.body, get.body]) assert.ok(!body.includes("ABCDEFGHIJ"), "no raw key in any response");
  assert.ok(!JSON.stringify(await s.x.w.store.list("")).includes("ABCDEFGHIJ"), "no raw key anywhere in storage");
  assert.equal(maskKey("short"), "••••");
  for (const [patch, err] of [[{ mode: "FREE" }, "bad_mode"], [{ extra: 1 }, "unknown_field"], [{ slots: { l1: { provider: "other" } } }, "bad_provider"], [{ slots: { l1: { provider: "openai", model: "../x" } } }, "bad_model"], [{ keys: { openai: { apiKey: "sk-••••8f2a" } } }, "bad_api_key"], [{ slots: { l1: { provider: "anthropic" } } }, "no_key_for_anthropic"]]) {
    const r = await s.call("owner", "PUT", "", patch); assert.deepEqual([r.status, j(r).error], [422, err]);
  }
});
test("P3b-AI4 DEMO needs an explicit acknowledgement and shows the warning; ENTERPRISE refuses a Gemini key not attested as billed", async () => {
  const s = await aiStack()(), g = { gemini: { apiKey: "AIzaTESTTESTTESTTEST1234" } };
  assert.equal(j(await s.call("owner", "PUT", "", { mode: "DEMO_FREE_AI", keys: g, slots: { l1: { provider: "gemini" } } })).error, "acknowledge_unpaid_terms_required");
  const demo = await s.call("owner", "PUT", "", { mode: "DEMO_FREE_AI", acknowledgeUnpaidTerms: true, keys: g, slots: { l1: { provider: "gemini" } } }); assert.equal(demo.status, 200); assert.match(j(demo).settings.warning, /DEMO_FREE_AI/);
  assert.equal(j(await s.call("owner", "PUT", "", { mode: "ENTERPRISE_PAID_AI" })).error, "gemini_key_not_attested_as_billed");
  assert.equal((await s.call("owner", "PUT", "", { mode: "ENTERPRISE_PAID_AI", keys: { gemini: { billed: true } } })).status, 200);
});
test("P3b-AI5 /test reports success or a fixed code, never the key or the provider's body; adapterFor builds from the stored slot", async () => {
  let fail = null; const s = await aiStack({ fetchImpl: async () => { if (fail === "http") return { ok: false, status: 401, json: async () => ({ error: SECRET }) }; if (fail === "net") throw new Error("boom " + SECRET); return openaiReply({ ok: true }); } })();
  const t = (b) => s.call("owner", "POST", "/test", b);
  assert.equal(j(await t({ provider: "openai", apiKey: SECRET })).ok, true);
  fail = "http"; assert.equal(j(await t({ provider: "openai", apiKey: SECRET })).error, "ai_http_401");
  fail = "net"; const r = await t({ provider: "openai", apiKey: SECRET }); assert.equal(j(r).error, "ai_unreachable"); assert.ok(!r.body.includes("ABCDEFGHIJ"));
  assert.equal((await t({ slot: "l1" })).status, 422);
  assert.equal(await s.settings.adapterFor("l1"), null, "nothing stored: rules only");
  fail = null; await s.call("owner", "PUT", "", { mode: "ENTERPRISE_PAID_AI", keys: { openai: { apiKey: SECRET } }, slots: { l1: { provider: "openai" } } });
  assert.equal((await s.settings.adapterFor("l2")).mode, "ENTERPRISE_PAID_AI");
});

/* ---------- policy floor ---------- */
test("P3b-PF1 the platform floor: only the dns card may become automatic; blanket, [shared]/[server] types, approval cards and unknown keys are refused", () => {
  const leafActions = (tree, id) => TREES[tree]?.leaves.find((l) => l.id === id)?.actions || null, ctx = { cards: WAVE1_CARDS, actionToCard: ACTION_TO_CARD, leafActions };
  const bad = (entries, d = "APPROVAL_L2") => floorViolations({ version: 1, default: d, entries }, ctx);
  assert.deepEqual(bad({ "fix:dns": "AUTO_L1", "leaf:network:N-8": "PROACTIVE_AUTO", "fix:spooler_device": "DISABLED", "type:1": "GUIDE_ONLY" }), []);
  assert.ok(bad({}, "AUTO_L1").length);
  for (const f of Object.keys(WAVE1_CARDS).filter((x) => x !== "dns")) assert.equal(bad({ ["fix:" + f]: "AUTO_L1" }).length, 1, f);
  for (const k of ["fix:printer", "fix:network", "type:1", "type:26", "leaf:printer:PR-L4", "leaf:network:NOPE"]) assert.equal(bad({ [k]: "AUTO_L1" }).length, 1, k);
});
test("P3b-PF2 GET/PUT /api/policy: staff read, lead writes with a revision and a durable audit record; below the floor is 422", async () => {
  const x = await base(), policy = createPolicyService({ store: x.w.store, trees: TREES, auditStrict: x.strict, now: x.w.now });
  const as = { lead: { ok: true, tenantId: T, actor: "it_approver", personId: x.w.P.lead1 }, tech: { ok: true, tenantId: T, actor: "l2_engineer", personId: x.w.P.tech1 }, emp: { ok: true, tenantId: T, actor: "employee", personId: x.w.P.emp } };
  const api = createPolicyApi({ policy, authorize: async (r) => as[r.as] || { ok: false } }), call = (who, method, body) => api({ as: who, method, path: "/api/policy", headers: {}, body: body ? JSON.stringify(body) : "" });
  assert.equal((await call("emp", "GET")).status, 403); assert.equal((await call(null, "GET")).status, 401); assert.equal(j(await call("tech", "GET")).revision, 0);
  assert.equal((await call("tech", "PUT", { revision: 0, matrix: autoMatrix })).status, 403);
  assert.equal((await call("lead", "PUT", { revision: 0, matrix: { ...autoMatrix, entries: { "fix:wu_reset": "AUTO_L1" } } })).status, 422);
  assert.equal((await call("lead", "PUT", { revision: 0, matrix: autoMatrix })).status, 200);
  assert.equal((await call("lead", "PUT", { revision: 0, matrix: autoMatrix })).status, 409);
  assert.deepEqual(await policy.matrixFor(T), autoMatrix);
  const blind = createPolicyService({ store: x.w.store, auditStrict: async () => null }); assert.equal((await blind.write(T, autoMatrix, { actor: "p", revision: 1 })).error, "audit_unavailable");
});

/* ---------- probes ---------- */
test("P3b-PR1 only requested, well-typed facts survive; probes follow the tree; only device-proven conditions count", () => {
  assert.deepEqual(sanitizeProbeFacts(["ip_apipa"], { ip_apipa: true, proxy_manual: true, evil: "x" }), { ip_apipa: true });
  assert.deepEqual(sanitizeProbeFacts(["ip_apipa", "disk_free"], { ip_apipa: "true", disk_free_percent: 999 }), {});
  assert.ok(probesForRoute(TREES, "network", "د").includes("name_resolution"));
  assert.equal(provenDecision({ trees: TREES, decide, tree: "network", entry: "د", probeFacts: { ip_ok_name_fail: true } }).leaf, "N-8");
  assert.equal(provenDecision({ trees: TREES, decide, tree: "network", entry: "د", probeFacts: { ip_ok_name_fail: false } }), null);
  assert.equal(provenDecision({ trees: TREES, decide, tree: "network", entry: "د", probeFacts: {} }), null);
});
test("P3b-PR2 a probe request is bound to one device, answered once, expires; watcher reports start nothing", async () => {
  const x = await base(), probes = createProbeService({ store: x.w.store, now: x.w.now });
  const q = await probes.request({ tenantId: T, ticketId: 1, deviceId: x.w.deviceId, probes: ["ip_apipa", "nope"] }); assert.deepEqual(q.probes, ["ip_apipa"]);
  const device = (await x.w.devices.getActive(x.w.deviceId)).device, other = { tenantId: T, deviceId: "dv_" + "0".repeat(32) };
  assert.equal((await probes.claim({ device: other })).request, null);
  assert.equal((await probes.submit({ device: other, requestId: q.requestId, facts: { ip_apipa: true } })).reason, "unknown_request");
  assert.equal((await probes.submit({ device, requestId: q.requestId, facts: { ip_apipa: true } })).ok, true);
  assert.equal((await probes.submit({ device, requestId: q.requestId, facts: { ip_apipa: false } })).reason, "unknown_request");
  await probes.request({ tenantId: T, ticketId: 2, deviceId: x.w.deviceId, probes: ["ip_apipa"] }); x.w.clock.t += 11 * 60_000;
  assert.equal((await probes.claim({ device })).request, null); assert.equal((await probes.sweep(T)).expired.length, 1);
  assert.equal((await probes.watchReport({ device, findings: [{ kind: "apipa", at: "2026-12-14T10:00:00Z" }, { kind: "run_this" }] })).stored, 1);
  assert.equal((await x.w.store.list("t/" + T + "/ordq/")).length, 0);
});

/* ---------- bot ---------- */
const PNG = (() => { const chunk = (type, data) => { const b = Buffer.alloc(12 + data.length); b.writeUInt32BE(data.length, 0); b.write(type, 4, "latin1"); data.copy(b, 8); return b; }; return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk("IHDR", Buffer.alloc(13)), chunk("eXIf", Buffer.from("GPS-SECRET-LOCATION")), chunk("iTXt", Buffer.from("XML:com.adobe.xmp AUTHOR-SECRET")), chunk("IDAT", Buffer.alloc(4)), chunk("IEND", Buffer.alloc(0))]); })();
const ROUTES = { dns: { tree: "network", entry: "د" }, room: { tree: "rooms", entry: "none" }, none: { tree: null, entry: "none" } };
async function botStack({ classify, gateFor, matrix = autoMatrix, adapter = null, routes = null } = {}) {
  const x = await base(), probes = createProbeService({ store: x.w.store, now: x.w.now });
  const desk = createNativeDesk({ store: x.w.store, tenantId: T, now: x.w.now, ...(classify ? { classify } : {}), ...(gateFor ? { gateFor } : {}) });
  const deskFor = () => desk, bridge = createRunBridge({ orders: x.orders, deskFor, now: x.w.now });
  const actionToFix = { dns_reset: "dns" }, coordinatorFor = () => createCoordinator({ trees: TREES, decide, verifyMap: VERIFY, cards: WAVE1_CARDS, actionToCard: ACTION_TO_CARD, actionToFix, matrixFor: () => matrix, desk });
  const routeText = (t) => (routes || ROUTES)[t.split(" ")[0]] || ROUTES.none;
  const bot = createBot({ store: x.w.store, deskFor, coordinatorFor, bridge, probes, ownership: x.ownership, devices: x.w.devices, trees: TREES, decide, routeText, fallbackAdapter: adapter, matrixFor: () => matrix, now: x.w.now });
  probes.setListener(bot.onProbeFacts);
  await x.orders.setAutoFixes({ tenantId: T, actorPersonId: x.w.P.lead1, fixes: ["dns"] });
  const api = createBotApi({ bot, authorize: async (r) => (r.as ? { ok: true, tenantId: T, actor: r.as.actor, personId: r.as.id } : { ok: false }) });
  const say = async (body, who = { actor: "employee", id: x.w.P.emp }) => { const r = await api({ as: who, method: "POST", path: "/api/bot/message", headers: {}, body: JSON.stringify(body) }); return { status: r.status, ...j(r) }; };
  const device = (await x.w.devices.getActive(x.w.deviceId)).device;
  const answerProbe = async (facts) => { const c = await probes.claim({ device }); assert.ok(c.request, "a probe was requested"); return { request: c.request, result: await probes.submit({ device, requestId: c.request.requestId, facts }) }; };
  return { x, desk, bot, say, probes, device, answerProbe };
}
test("P3b-BT1 real registry: probe proves dns, yet the fix is not owner-confirmed, so the ticket goes to L2 and nothing is queued", async () => {
  const s = await botStack(), a = await s.say({ text: "dns sites do not open since morning" }); assert.equal(a.phase, "probing", JSON.stringify(a));
  const { request } = await s.answerProbe({ ip_ok_name_fail: true, ip_apipa: false, teamviewer_client_id: "123456789" }); assert.ok(request.probes.includes("teamviewer_client_id"));
  const rec = (await s.desk.get(a.ticketId)).record; assert.equal(rec.state, "ESCALATED_L2"); assert.equal(rec.teamviewerClientId, "123456789"); assert.ok(rec.handoff.escalationReasons.includes("fix_not_owner_confirmed")); assert.ok(rec.l2Summary === undefined || rec.l2Summary.source === "rules");
  assert.equal((await s.x.w.store.list("t/" + T + "/ordq/")).length, 0);
});
test("P3b-BT2 AI-routed: unproven stays non-automatic; proven by the device's own reading it follows the card and the policy (TEST-ONLY classifier) and only the employee closes it", async () => {
  const provider = { name: "fake", paid: true, generate: async () => ({ tree: "network", entry: "د", outOfScope: false, reply: "" }) };
  const { createAiAdapter } = await import("../lib/business/ai-hybrid.mjs"), adapter = createAiAdapter({ mode: "ENTERPRISE_PAID_AI", provider });
  const mk = () => botStack({ classify: cleared, gateFor: openGate, adapter });
  const no = await mk(), a = await no.say({ text: "zzz les sites ne marchent pas" }); await no.answerProbe({ ip_ok_name_fail: false });
  assert.notEqual((await no.desk.get(a.ticketId)).record.state, "AUTO_REMEDIATING"); assert.equal((await no.x.w.store.list("t/" + T + "/ordq/")).length, 0);
  const s = await mk(), b = await s.say({ text: "zzz les sites ne marchent pas" }); await s.answerProbe({ ip_ok_name_fail: true });
  const rec = (await s.desk.get(b.ticketId)).record; assert.equal(rec.state, "AUTO_REMEDIATING", JSON.stringify(rec.handoff)); assert.ok(rec.diagnostics.includes("ai_routed:proven_by_probe")); assert.equal(rec.runs[0].category, "automatic");
  assert.equal((await s.say({ action: "solved", conversationId: b.conversationId })).status, 409, "nothing verified yet");
  await s.desk.recordOutcome(b.ticketId, { outcome: "success", verification: "verified" });
  assert.equal((await s.say({ action: "solved", conversationId: b.conversationId })).phase, "closed"); assert.equal((await s.desk.get(b.ticketId)).record.state, "RESOLVED_AUTO");
});
test("P3b-BT3 the policy wins: proven dns with company default approval never runs by itself", async () => {
  const s = await botStack({ classify: cleared, gateFor: () => ({ ...openGate(), matrix: { version: 1, default: "APPROVAL_L2", entries: {} } }), matrix: { version: 1, default: "APPROVAL_L2", entries: {} } });
  const a = await s.say({ text: "dns broken again" }); await s.answerProbe({ ip_ok_name_fail: true });
  assert.equal((await s.desk.get(a.ticketId)).record.state, "ESCALATED_L2"); assert.equal((await s.x.w.store.list("t/" + T + "/ordq/")).length, 0);
});
test("P3b-BT4 GUIDED: yes/no questions open guidance only; 'solved' closes as RESOLVED_GUIDED, 'still broken' escalates", async () => {
  for (const [end, state] of [["solved", "RESOLVED_GUIDED"], ["still_broken", "ESCALATED_L2"]]) {
    const s = await botStack({ routes: { pr: { tree: "printer", entry: "أ" } } });
    let a = await s.say({ text: "pr printer does nothing" }); if (a.phase === "probing") { await s.answerProbe({}); a = await s.say({ action: "status", conversationId: a.conversationId }); }
    assert.equal(a.phase, "asking", JSON.stringify(a)); a = await s.say({ action: "yes", conversationId: a.conversationId }); assert.equal(a.phase, "guided", JSON.stringify(a)); assert.ok(a.steps.length);
    assert.equal((await s.say({ action: end, conversationId: a.conversationId })).status, 200); assert.equal((await s.desk.get(a.ticketId)).record.state, state);
    assert.equal((await s.x.w.store.list("t/" + T + "/ordq/")).length, 0);
  }
});
test("P3b-BT5 out of scope escalates; an unanswered probe times out to a person; other people, staff and client-chosen fields are refused", async () => {
  const s = await botStack(), out = await s.say({ text: "none the server room is on fire" }); assert.equal((await s.desk.get(out.ticketId)).record.state, "ESCALATED_L2");
  const a = await s.say({ text: "dns sites do not open" }); s.x.w.clock.t += 11 * 60_000;
  const st = await s.say({ action: "status", conversationId: a.conversationId }); assert.ok(["waiting_l2", "asking"].includes(st.phase), st.phase);
  assert.equal((await s.say({ action: "status", conversationId: a.conversationId }, { actor: "employee", id: s.x.w.P.tech1 })).status, 404);
  assert.equal((await s.say({ text: "dns x y z" }, { actor: "l2_engineer", id: s.x.w.P.tech1 })).status, 403);
  for (const extra of [{ deviceId: s.x.w.deviceId }, { facts: { ip_ok_name_fail: true } }, { fixId: "dns" }]) assert.equal((await s.say({ text: "dns sites do not open", ...extra })).status, 400);
  assert.equal((await s.say({ text: "dns sites do not open", image: "!!!" })).status, 422);
});
test("P3b-BT6 the image reaches the model without EXIF/XMP and is never stored; a password in the text is redacted before storage", async () => {
  const seen = []; const { createAiAdapter } = await import("../lib/business/ai-hybrid.mjs");
  const adapter = createAiAdapter({ mode: "ENTERPRISE_PAID_AI", provider: { name: "fake", paid: true, generate: async (r) => { seen.push(r); return r.image ? { error_codes: ["0x80070005"] } : { tree: "network", entry: "د", outOfScope: false, reply: "" }; } } });
  const s = await botStack({ adapter }); const a = await s.say({ text: "dns my password is Tunis2024! help", image: PNG.toString("base64") }); assert.equal(a.status, 200, JSON.stringify(a));
  const sent = seen.find((r) => r.image).image.bytes.toString("latin1"); assert.ok(!/SECRET-LOCATION|AUTHOR-SECRET/.test(sent)); assert.ok(sent.includes("IHDR"));
  const stored = JSON.stringify(await s.x.w.store.list("")); assert.ok(!stored.includes("Tunis2024")); assert.ok(!stored.includes(PNG.toString("base64").slice(0, 40))); assert.ok(!stored.includes("SECRET-LOCATION"));
  assert.ok(a.notes.some((n) => /لا ترسل أي كلمة سر/.test(n)));
});
test("P3b-BT7 every GUIDED action atom has Arabic text and every non-probe observation of a GUIDED leaf has a question; no text carries a command or asks for a password", () => {
  const keys = new Set(Object.values(PROBES).flatMap(Object.keys));
  for (const t of Object.values(TREES)) for (const l of t.leaves) if (l.cls === "G") { for (const a of l.actions || []) assert.ok(GUIDE_TEXT[a], a); for (const k of Object.keys(l.when || {})) if (!keys.has(k)) assert.ok(QUESTION_TEXT[k], k); }
  for (const v of [...Object.values(GUIDE_TEXT), ...Object.values(QUESTION_TEXT)]) assert.ok(!/https?:|ipconfig|netsh|أرسل (?:كلمة|رمز)/i.test(v), v);
});

/* ---------- desk approval, remote session, visibility ---------- */
async function deskStack({ real = false } = {}) {
  const x = await base(), desk = createNativeDesk({ store: x.w.store, tenantId: T, now: x.w.now, ...(real ? {} : { classify: cleared }) });
  const deskFor = () => desk, bridge = createRunBridge({ orders: x.orders, deskFor, now: x.w.now });
  const approvals = createDeskApprovals({ authority: x.w.authority, bridge, ownership: x.ownership, deskFor, now: x.w.now });
  const api = createDeskApi({ deskFor, bridge, approvals, authorize: async (r) => ({ ok: true, tenantId: T, ...r.as }) });
  const P = x.w.P, lead = { actor: "it_approver", personId: P.lead1 }, tech = { actor: "l2_engineer", personId: P.tech1 }, emp = { actor: "employee", personId: P.emp };
  const call = async (as, p, body, method = "POST") => { const r = await api({ as, method, path: "/api/desk/tickets" + p, headers: {}, body: body ? JSON.stringify(body) : "" }); return { status: r.status, ...j(r) }; };
  const ticket = async (o = {}) => { const t = await desk.openRaw({ description: "internal site does not resolve", deviceId: x.w.deviceId, requester: { personId: P.emp }, openedBy: P.emp, ...o }); await desk.diagnose(t.ticketId, { triage: { fixId: "dns" } }); return t.ticketId; };
  return { x, desk, call, ticket, lead, tech, emp };
}
test("P3b-AP1 a lead approves: authority approval, desk transition and ONE signed order; technician, employee, requester and opener are refused", async () => {
  const s = await deskStack(), id = await s.ticket();
  assert.equal((await s.call(s.tech, `/${id}/approve`, { approve: true })).status, 403);
  assert.equal((await s.call(s.emp, `/${id}/approve`, { approve: true })).status, 403);
  const mine = await s.ticket({ openedBy: s.x.w.P.lead1 }); assert.equal((await s.call(s.lead, `/${mine}/approve`, { approve: true })).error, "self_approval");
  const r = await s.call(s.lead, `/${id}/approve`, { approve: true }); assert.equal(r.status, 200, JSON.stringify(r)); assert.equal(r.run.queued, true, JSON.stringify(r));
  const c = await s.x.orders.claim({ device: (await s.x.w.devices.getActive(s.x.w.deviceId)).device }); assert.deepEqual([c.order.fixId, c.order.category], ["dns", "approved"]);
  assert.equal((await s.call(s.lead, `/${id}/approve`, { approve: true })).status, 409);
});
test("P3b-AP2 deny clears the proposal; with the real registry there is nothing to approve", async () => {
  const s = await deskStack(), id = await s.ticket(), r = await s.call(s.lead, `/${id}/approve`, { approve: false }); assert.equal(r.state, "ESCALATED_L2"); assert.equal((await s.desk.get(id)).record.proposedFix, null);
  const real = await deskStack({ real: true }), rid = await real.ticket(); assert.equal((await real.call(real.lead, `/${rid}/approve`, { approve: true })).error, "no_approvable_fix");
});
test("P3b-AP3 remote session returns a TeamViewer link with digits only; an employee sees only their own tickets and cannot open one for someone else", async () => {
  const s = await deskStack(), id = await s.ticket({ teamviewerClientId: "987654321" });
  const r = await s.call(s.tech, `/${id}/remote-session`, { startedAt: "2026-12-14T10:00:00Z", purpose: "look" }); assert.equal(r.connectUrl, "teamviewer10://control?device=987654321");
  const foreign = await s.ticket({ requester: { personId: s.x.w.P.tech1 }, openedBy: s.x.w.P.tech1 });
  assert.equal((await s.call(s.emp, `/${foreign}`, null, "GET")).status, 404); assert.equal((await s.call(s.emp, `/${foreign}/reject`, {})).status, 404);
  assert.deepEqual((await s.call(s.emp, "", null, "GET")).tickets.map((t) => t.id), [id]);
  for (const a of ["diagnose", "remediate", "outcome", "run"]) assert.equal((await s.call(s.emp, `/${id}/${a}`, { outcome: "success", verification: "verified" })).status, 403, a);
  const made = await s.call(s.emp, "", { description: "my screen is black", requester: { personId: s.x.w.P.lead1 }, deviceId: s.x.w.deviceId }); const rec = (await s.desk.get(made.ticketId)).record;
  assert.deepEqual([rec.requester.personId, rec.deviceId, rec.openedBy], [s.x.w.P.emp, null, s.x.w.P.emp]);
});

/* ---------- onboarding and server composition ---------- */
test("P3b-ON1 onboarding: owner creates a company only from a signed record; lead adds employees, device token and mapping; others are refused", async () => {
  const x = await base(), seen = [], companies = { create: async (record, sig) => { seen.push([record, sig]); return sig === "good" ? { ok: true, tenantId: "new-co", firstLeadPersonId: "pr_x", created: true } : { ok: false, reason: "bad_signature" }; } };
  const owner = x.w.P.lead2, as = { owner: { ok: true, tenantId: T, actor: "employee", personId: owner }, lead: { ok: true, tenantId: T, actor: "it_approver", personId: x.w.P.lead1 }, tech: { ok: true, tenantId: T, actor: "l2_engineer", personId: x.w.P.tech1 } };
  const api = createOnboardingApi({ companies, persons: x.w.persons, devices: x.w.devices, ownership: x.ownership, authorize: async (r) => as[r.as] || { ok: false }, ownerPersonIds: [owner] });
  const call = async (who, body) => { const r = await api({ as: who, method: "POST", path: "/api/onboarding", headers: {}, body: JSON.stringify(body) }); return { status: r.status, ...j(r) }; };
  assert.equal((await call(null, { step: "employee" })).status, 401); assert.equal((await call("tech", { step: "device_token" })).status, 403);
  assert.equal((await call("lead", { step: "company", record: {}, signature: "good" })).status, 403);
  assert.equal((await call("owner", { step: "company", record: {}, signature: "bad" })).error, "bad_signature"); assert.equal((await call("owner", { step: "company", record: {}, signature: "good" })).tenantId, "new-co");
  const emp = await call("lead", { step: "employee", entraObjectId: guid(), role: "employee", displayName: "A" }); assert.equal(emp.status, 201);
  assert.equal((await call("lead", { step: "employee", entraObjectId: guid(), role: "lead" })).error, "bad_role");
  assert.equal((await call("lead", { step: "employee", tenantId: "other-co", entraObjectId: guid(), role: "employee" })).status, 403);
  assert.equal((await call("owner", { step: "device_token" })).status, 403);
  const tok = await call("lead", { step: "device_token", deviceClass: "self" }); assert.equal(tok.status, 201); assert.ok(tok.enrollmentToken);
  const en = await x.w.devices.enroll({ token: tok.enrollmentToken, publicKeyPem: newDeviceKey().publicKeyPem, keyStorage: "software", hostname: "pc-2" }); assert.equal(en.ok, true);
});
test("P3b-HS1 composed server: the new routes need a real session; writes need Origin + CSRF; the admin route answers 403 to a non-owner", async () => {
  const x = await base(), sessions = createSessionService({ store: x.w.store, secrets: { current: "s".repeat(40) }, now: x.w.now }), origin = "https://desk.example";
  const policy = createPolicyService({ store: x.w.store, trees: TREES, auditStrict: x.strict }), aiSettings = createAiSettings({ store: x.w.store, ...KEYS });
  const none = async () => ({ status: 404, body: "{}" }), server = composeServer({ authApi: none, deviceApi: none, deskFor: () => ({}), policy, aiSettings, ownerPersonIds: [x.w.P.lead2], sessions, persons: x.w.persons, origin });
  const { port } = await server.listen(0);
  try {
    const s = sessions.issue({ tenantId: T, personId: x.w.P.lead1 }), url = "http://127.0.0.1:" + port, cookie = "__Host-vd_b=" + s.cookie;
    assert.equal((await fetch(url + "/api/policy")).status, 401);
    assert.equal((await fetch(url + "/api/policy", { headers: { cookie } })).status, 200);
    assert.equal((await fetch(url + "/api/admin/ai-settings", { headers: { cookie } })).status, 403);
    const put = (h) => fetch(url + "/api/policy", { method: "PUT", headers: { cookie, ...h }, body: JSON.stringify({ revision: 0, matrix: autoMatrix }) });
    assert.equal((await put({})).status, 401); assert.equal((await put({ origin, "x-csrf": s.csrf })).status, 200);
  } finally { await server.close(); }
});

/* ---------- enterprise agent (static + pwsh with stubs) ---------- */
const AGENT = path.join(ROOT, "agent", "enterprise");
const files = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? files(path.join(d, e.name)) : [path.join(d, e.name)]));
test("P3b-EA1 contracts: 16 playbooks = the 16 card ids; probe ids and fact names match the server contract; ASCII; no Invoke-Expression", () => {
  assert.deepEqual(fs.readdirSync(path.join(AGENT, "playbooks")).map((f) => f.replace(/\.ps1$/, "")).sort(), Object.keys(WAVE1_CARDS).sort());
  const probes = fs.readFileSync(path.join(AGENT, "VeloDesk-Probes.ps1"), "utf8");
  for (const id of PROBE_IDS) assert.match(probes, new RegExp("\\n\\s+'" + id + "'\\{"), id);
  for (const k of new Set(Object.values(PROBES).flatMap(Object.keys))) if (k !== "work_offline") assert.ok(new RegExp("\\['" + k + "'\\]").test(probes), k);
  for (const f of files(AGENT)) { const s = fs.readFileSync(f, "utf8"); assert.ok(!/[^\x00-\x7f]/.test(s), f); assert.ok(!/Invoke-Expression|\biex\b|DownloadString/i.test(s), f); }
  const creds = fs.readFileSync(path.join(AGENT, "playbooks", "outlook_creds_ost.ps1"), "utf8"); assert.ok(!/Remove-Item/.test(creds));
});
const ps = (script) => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "vde-")), f = path.join(d, "t.ps1"); fs.writeFileSync(f, script.replace("\n", "\n$ErrorActionPreference='Stop'\n")); // the param line stays first
  const r = spawnSync(PWSH, ["-NoProfile", "-NonInteractive", "-File", f, AGENT, d], { encoding: "utf8", env: PS_ENV }); fs.rmSync(d, { recursive: true, force: true });
  assert.equal(r.status, 0, r.stderr + r.stdout); return r.stdout.trim().split("\n").map((l) => l.trim());
};
test("P3b-EA2 [pwsh7 stubs] every file parses; a playbook plans by default, refuses unsigned apply, rolls back a failed verification and never claims success it cannot measure", { skip: !PWSH }, () => {
  const out = ps(`param($Agent,$Tmp)
foreach($f in Get-ChildItem $Agent -Recurse -Filter *.ps1){ $e=$null;$t=$null; [void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName,[ref]$t,[ref]$e); if($e.Count){ throw $f.Name } }
. (Join-Path $Agent 'VeloDesk-Playbooks.ps1')
function Get-AuthenticodeSignature{ @{Status='NotSigned'} }
$script:fail=$true; function Get-VdeNameFail{ $script:fail }
function Clear-DnsClientCache{ $script:fail=$false }
(Invoke-VdPlaybook -Id dns).status; (Invoke-VdPlaybook -Id dns -Apply).reasons[0]; (Invoke-VdPlaybook -Id dns -Apply -AllowUnsigned).status
(Invoke-VdPlaybook -Id nope).reasons[0]
$script:fail=$true; function Clear-DnsClientCache{ }
(Invoke-VdPlaybook -Id dns -Apply -AllowUnsigned).status
(Invoke-VdPlaybook -Id dns -Apply -AllowUnsigned).reasons -join ','
function Get-VdeSpoolerFacts{ @{scope='server';spooler='stopped'} }
(Invoke-VdPlaybook -Id spooler_device -Apply -AllowUnsigned).reasons[0]
`);
  assert.deepEqual(out, ["planned", "unsigned_playbook", "success", "unknown_playbook", "failed", "verification_failed,no_rollback_escalate", "server_or_shared_printer"]);
});
test("P3b-EA3 [pwsh7 stubs] agent cycle: probe turn sends only measured facts, watchers report a change once and queue while offline, self-heal is off unless configured", { skip: !PWSH }, () => {
  const out = ps(`param($Agent,$Tmp)
. (Join-Path $Agent 'VeloDesk-EnterpriseAgent.ps1')
$script:sent=@(); $script:online=$false
function Invoke-VdApi($Cfg,$Key,[string]$Path,$BodyObj){ $script:sent+=,((ConvertTo-Canonical $BodyObj)); if($Path -like '*claim'){ return @{ok=$true;json=(ConvertFrom-Json '{"request":{"requestId":"pq_1","probes":["ip_apipa","outlook_work_offline"]}}')} }; return @{ok=$script:online} }
function Get-VdeApipa{ $true }
Invoke-VdeProbeTurn @{} $null | Out-Null; $script:sent[1]
Add-VdeFindings $Tmp @{apipa=$true}; Add-VdeFindings $Tmp @{apipa=$true}
Send-VdeFindings @{} $null $Tmp; @(Read-VdeJson (Join-Path $Tmp 'watch-queue.json') | Where-Object{$_}).Count
$script:online=$true; Send-VdeFindings @{} $null $Tmp; @(Read-VdeJson (Join-Path $Tmp 'watch-queue.json') | Where-Object{$_}).Count
Invoke-VdeSelfHeal ([pscustomobject]@{}) $Tmp
`);
  assert.equal(JSON.parse(out[0]).facts.ip_apipa, true); assert.deepEqual(Object.keys(JSON.parse(out[0]).facts), ["ip_apipa"]);
  assert.deepEqual(out.slice(1), ["1", "0", "self_heal_off"]);
});
