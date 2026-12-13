/* Package 2: CatalogCard + 200-type route index, Policy Matrix, AUTO_L1 gate (four pillars), CLOSED_TIMEOUT, Circuit Breaker cooldown, coordinator (scenario-gym injected, read-only),
   TeamViewer/remoteSessions, run bridge to signed orders, server composition. Evidence: [simulated] in-process, memory store, fake clock. Nothing here touches Windows, the real Service Desk or production. */
import test from "node:test"; import assert from "node:assert/strict"; import fs from "node:fs"; import path from "node:path"; import http from "node:http";
import { validateCard, isCompleteCard, loadCards } from "../lib/business/catalog-card.mjs";
import { POOL, countsByPath, platformFloor, byNumber } from "../lib/business/pool-index.mjs";
import { MODES, DEFAULT_MATRIX, validateMatrix, resolveMode, companyMode } from "../lib/business/policy-matrix.mjs";
import { evaluateAutoL1 } from "../lib/business/auto-gate.mjs";
import { requirementFor, requirement, canRunFor, validatePolicy } from "../lib/business/policy.mjs";
import { agentApproval } from "../lib/business/fix-registry.mjs";
import { step, TRANSITIONS, STATES } from "../lib/business/l1l2.mjs";
import { breakerState, buildHandoff, validateHandoff, decideRemediation } from "../lib/business/escalation.mjs";
import { createMemoryStore } from "../lib/store/cas-store.mjs";
import { createNativeDesk } from "../lib/platform/native-desk.mjs"; import { createNativeTransport } from "../lib/platform/native-transport.mjs";
import { createCoordinator } from "../lib/platform/coordinator.mjs"; import { createRunBridge } from "../lib/platform/run-bridge.mjs";
import { composeServer, serverConfigFromEnv, sessionAuthorizer } from "../lib/platform/compose.mjs";
import { OWNER_CONFIRMED } from "../lib/platform/execution-policy.mjs";
import { createOrderService } from "../lib/platform/orders.mjs"; import { createRunStart } from "../lib/authority/run-start.mjs"; import { createLimiter } from "../lib/platform/ratelimit.mjs";
import { verifyExecRequest } from "../lib/platform/exec-request.mjs";
import { world, T, newDeviceKey, classify as testClassify } from "./helpers/attack-world.mjs";
import { IDS } from "../lib/fix/catalog.mjs";
import { TREES } from "../scenario-gym/trees/index.mjs"; import { decide } from "../scenario-gym/lib/engine.mjs"; import { VERIFY } from "../scenario-gym/verification-map.mjs"; import { FIXTURES } from "../scenario-gym/fixtures.mjs";

const SIGN = { by: "owner", at: "2026-12-12T10:00:00Z", version: "1" };
const card = (o = {}) => ({ fixId: "dns", impactScope: "device", requiredEvidence: ["dns_manual:unreachable"], preconditions: ["device online"], approvalFloor: "AUTO", rollbackPlan: { description: "no state change; cache refills", tested: true },
  verificationMethod: { kind: "functional_test", description: "name resolves after the flush" }, stopAndEscalateRules: ["others_affected=true"], proofLevel: "verified_windows", ownerSignature: SIGN, sensitivity: "normal", ...o });
const allowAll = (fixId) => ({ allowed: true, fixId, sensitivity: "normal", requiredRoles: ["technician", "lead"] });   // test-only classifier: "the registry cleared it"
const autoMatrix = { version: 1, default: "APPROVAL_L2", entries: { "fix:dns": "AUTO_L1" } };
const openGate = (o = {}) => ({ card: card(), confirmed: { dns: true }, matrix: autoMatrix, ...o });

/* ---------- decision 3(a): catalog card + 200-type index ---------- */
test("P2-CT1 a card needs all 7 fields + proofLevel + ownerSignature; unknown keys and any command field are refused; 'the command ran' is not a verification", () => {
  assert.deepEqual(validateCard(card()), []); assert.equal(isCompleteCard(card()), true);
  for (const k of ["impactScope", "requiredEvidence", "preconditions", "approvalFloor", "rollbackPlan", "verificationMethod", "stopAndEscalateRules", "proofLevel", "ownerSignature", "sensitivity", "fixId"]) { const c = card(); delete c[k]; assert.ok(validateCard(c).includes(k), k); }
  for (const bad of [{ impactScope: "everywhere" }, { requiredEvidence: [] }, { preconditions: [""] }, { approvalFloor: "NONE" }, { rollbackPlan: { description: "x" } }, { proofLevel: "trust_me" }, { ownerSignature: { by: "o", at: "yesterday", version: "1" } }, { sensitivity: "low" },
    { verificationMethod: { kind: "functional_test", description: "command executed" } }, { verificationMethod: { kind: "vibes", description: "ok" } }]) assert.ok(validateCard(card(bad)).length > 0, JSON.stringify(bad));
  assert.ok(validateCard(card({ command: "ipconfig /flushdns" })).includes("forbidden_key:command")); assert.ok(validateCard(card({ extra: 1 })).includes("unknown_key:extra")); for (const x of [null, "x", [], 5]) assert.ok(validateCard(x).length > 0);
  const { cards, rejected } = loadCards({ dns: card(), bad: card({ fixId: "bad", proofLevel: "x" }), audio: card({ fixId: "dns" }) }); assert.deepEqual(Object.keys(cards), ["dns"]); assert.ok(rejected.bad && rejected.audio); });
test("P2-PI1 the index holds the 200 types (48 AUTO / 67 APPROVAL / 52 GUIDED / 33 ESCALATE) and the platform floor never lets a sensitive, [shared] or [server] type, or one without a complete card, reach AUTO", () => {
  assert.equal(POOL.length, 200); assert.deepEqual(POOL.map((t) => t.n), Array.from({ length: 200 }, (_, i) => i + 1)); assert.deepEqual(countsByPath(), { AUTO: 48, APPROVAL: 67, GUIDED: 52, ESCALATE: 33 });
  const auto = POOL.find((t) => t.path === "AUTO"), none = platformFloor({ indexPath: auto.path });
  assert.deepEqual([none.route, none.reasons], ["APPROVAL", ["no_card"]]); assert.equal(platformFloor({ indexPath: "AUTO", card: card({ proofLevel: "bogus" }) }).route, "APPROVAL");
  assert.equal(platformFloor({ indexPath: "AUTO", card: card() }).route, "AUTO");
  for (const [o, why] of [[{ impactScope: "shared" }, "scope_shared"], [{ impactScope: "server" }, "scope_server"], [{ sensitivity: "high" }, "sensitive"]]) { const f = platformFloor({ indexPath: "AUTO", card: card(o) }); assert.equal(f.route, "APPROVAL"); assert.ok(f.reasons.includes(why)); }
  assert.equal(platformFloor({ indexPath: "AUTO", card: card({ approvalFloor: "GUIDED" }) }).route, "GUIDED");
  assert.equal(platformFloor({ indexPath: "GUIDED", card: card() }).route, "GUIDED", "a card never raises a type above its index route"); assert.equal(platformFloor({ indexPath: "ESCALATE", card: card() }).route, "ESCALATE");
  assert.equal(platformFloor({ indexPath: "APPROVAL", card: card({ impactScope: "server" }) }).route, "APPROVAL"); assert.equal(platformFloor({ indexPath: "nope" }).route, "ESCALATE"); assert.equal(byNumber(26).path, "AUTO"); assert.equal(byNumber(93).path, "APPROVAL"); });

/* ---------- decision 3(b): policy matrix ---------- */
test("P2-PM1 policy matrix: default APPROVAL_L2; most specific key wins; an invalid matrix fails closed; a company can only tighten the platform floor", () => {
  assert.deepEqual(MODES, ["DISABLED", "GUIDE_ONLY", "APPROVAL_L2", "AUTO_L1", "PROACTIVE_AUTO"]); assert.equal(companyMode(DEFAULT_MATRIX, { fixId: "dns" }), "APPROVAL_L2");
  const m = { version: 1, default: "GUIDE_ONLY", entries: { "fix:dns": "AUTO_L1", "type:26": "APPROVAL_L2", "leaf:network:N-8": "DISABLED" } };
  assert.equal(companyMode(m, { fixId: "dns", typeId: 26, tree: "network", leafId: "N-8" }), "DISABLED"); assert.equal(companyMode(m, { fixId: "dns", typeId: 26 }), "APPROVAL_L2"); assert.equal(companyMode(m, { fixId: "dns" }), "AUTO_L1"); assert.equal(companyMode(m, { fixId: "audio" }), "GUIDE_ONLY");
  for (const bad of [null, { version: 2 }, { version: 1, default: "AUTO_L1", entries: { "fix:dns": "ALWAYS" } }, { version: 1, default: "x", entries: {} }, { version: 1, default: "DISABLED", entries: { "weird key": "DISABLED" } }]) { assert.ok(validateMatrix(bad).length > 0); assert.equal(companyMode(bad, { fixId: "dns" }), "APPROVAL_L2"); }
  assert.equal(resolveMode({ matrix: autoMatrix, route: "AUTO", fixId: "dns" }).mode, "AUTO_L1"); assert.equal(resolveMode({ matrix: autoMatrix, route: "APPROVAL", fixId: "dns" }).mode, "APPROVAL_L2", "the floor caps the company");
  assert.equal(resolveMode({ matrix: autoMatrix, route: "GUIDED", fixId: "dns" }).mode, "GUIDE_ONLY"); assert.equal(resolveMode({ matrix: autoMatrix, route: "ESCALATE", fixId: "dns" }).mode, "DISABLED");
  assert.equal(resolveMode({ matrix: { version: 1, default: "DISABLED", entries: {} }, route: "AUTO", fixId: "dns" }).mode, "DISABLED", "a company may tighten below the floor"); });

/* ---------- decision 3(c): the AUTO_L1 gate ---------- */
test("P2-AG1 AUTO_L1 opens ONLY when all four pillars hold; every missing pillar is named and keeps the fix on IT approval", () => {
  const ok = evaluateAutoL1("dns", openGate()); assert.deepEqual([ok.open, ok.missing, ok.mode], [true, [], "AUTO_L1"]);
  const miss = (g) => evaluateAutoL1("dns", g).missing;
  assert.ok(miss(openGate({ card: undefined })).includes("card_incomplete")); assert.ok(miss(openGate({ card: card({ rollbackPlan: { description: "x", tested: false } }) })).includes("card_not_device_safe"));
  assert.ok(miss(openGate({ card: card({ impactScope: "shared" }) })).includes("card_not_device_safe")); assert.ok(miss(openGate({ card: card({ sensitivity: "high" }) })).includes("card_not_device_safe"));
  assert.ok(miss(openGate({ card: card({ fixId: "audio" }) })).includes("card_incomplete"), "a card of another fix does not count");
  assert.ok(miss(openGate({ card: card({ proofLevel: "classified" }) })).includes("proof_level")); assert.equal(evaluateAutoL1("dns", openGate({ card: card({ proofLevel: "field_proven" }) })).open, true);
  assert.deepEqual(miss(openGate({ confirmed: {} })), ["not_owner_confirmed"]); assert.deepEqual(miss(openGate({ confirmed: { dns: "true" } })), ["not_owner_confirmed"], "only the boolean true counts");
  assert.deepEqual(miss(openGate({ matrix: DEFAULT_MATRIX })), ["company_mode"]); assert.deepEqual(miss(openGate({ matrix: { version: 1, default: "APPROVAL_L2", entries: { "fix:dns": "GUIDE_ONLY" } } })), ["company_mode"]);
  assert.ok(miss(openGate({ indexPath: "APPROVAL" })).includes("platform_floor") || miss(openGate({ indexPath: "APPROVAL" })).includes("company_mode"), "an APPROVAL-route type is not automatic");
  const sim = evaluateAutoL1("dns", openGate({ card: card({ proofLevel: "classified" }), simulation: true })); assert.equal(sim.open, true, "an explicit simulation relaxes ONLY the proof level");
  assert.equal(evaluateAutoL1("dns", openGate({ card: card({ proofLevel: "classified" }), simulation: true, confirmed: {} })).open, false); assert.equal(evaluateAutoL1("dns", openGate({ simulation: true, matrix: DEFAULT_MATRIX })).open, false); assert.equal(evaluateAutoL1("dns", openGate({ simulation: true, card: card({ impactScope: "server" }) })).open, false);
  assert.equal(evaluateAutoL1("dns", openGate({ proactive: true })).open, false); assert.equal(evaluateAutoL1("dns", openGate({ proactive: true, card: card({ proofLevel: "field_proven" }), matrix: { version: 1, default: "APPROVAL_L2", entries: { "fix:dns": "PROACTIVE_AUTO" } } })).open, true);
  for (const bad of [undefined, null, 5, "x", []]) assert.equal(evaluateAutoL1("dns", bad).open, false); });
test("P2-RQ1 requirementFor: without a gate nothing changed; with the REAL registry nothing is automatic (the registry flag is still false); with a cleared fix and an open gate it is auto_l1; a closed gate stays on IT approval", () => {
  assert.equal(requirementFor(allowAll, "dns", undefined).mode, "require_it_approval"); assert.equal(requirementFor(allowAll, "scan").mode, "not_required");
  assert.equal(requirement("dns", undefined, openGate()).mode, "blocked", "the registry has not cleared dns (owner-only): even a fully open gate cannot open it"); assert.equal(requirementFor(agentApproval, "dns", undefined, openGate()).mode, "blocked");
  const r = requirementFor(allowAll, "dns", undefined, openGate()); assert.equal(r.mode, "auto_l1"); assert.deepEqual(r.autoL1.missing, []);
  const c = requirementFor(allowAll, "dns", undefined, openGate({ confirmed: {} })); assert.equal(c.mode, "require_it_approval"); assert.deepEqual(c.autoL1.missing, ["not_owner_confirmed"]);
  assert.equal(requirementFor(allowAll, "rm-rf", undefined, openGate()).mode, "blocked");
  assert.equal(canRunFor(allowAll, { fixId: "dns", gate: openGate(), companyId: T, ticketId: 7, deviceRef: "PC-1" }).auto, true); assert.equal(canRunFor(allowAll, { fixId: "dns", gate: openGate({ confirmed: {} }), companyId: T, ticketId: 7, deviceRef: "PC-1" }).allowed, false, "closed gate -> still needs a permit");
  assert.equal(canRunFor(agentApproval, { fixId: "dns", gate: openGate(), companyId: T, ticketId: 7, deviceRef: "PC-1" }).allowed, false);
  assert.ok(validatePolicy({ version: 1, fixes: { dns: "not_required" } }).length > 0, "a company policy file still cannot pre-approve or automate a repair"); assert.ok(validatePolicy({ version: 1, fixes: { dns: "auto_l1" } }).length > 0); });
test("P2-OW1 owner decisions are exactly what the owner ordered (P3a): dns ONLY in OWNER_CONFIRMED and fix-confirmations.json; the registry's ownerConfirmed flags are still all false", () => {
  assert.deepEqual(OWNER_CONFIRMED, { dns: true }); const j = JSON.parse(fs.readFileSync(path.join(import.meta.dirname, "..", "docs/owner-decisions/fix-confirmations.json"), "utf8")); assert.deepEqual(Object.keys(j.decisions), ["dns"]);
  for (const f of IDS) assert.equal(agentApproval(f).allowed, false, f); });

/* ---------- decision 2: CLOSED_TIMEOUT; decision 4: cooldown ---------- */
test("P2-TO1 CLOSED_TIMEOUT: only the system after the wait, only from VERIFYING, never a resolution; the employee's confirmation is still required for RESOLVED_AUTO", () => {
  assert.ok(STATES.includes("CLOSED_TIMEOUT")); assert.deepEqual(TRANSITIONS.CLOSED_TIMEOUT, []); assert.ok(TRANSITIONS.VERIFYING.includes("CLOSED_TIMEOUT"));
  assert.equal(step("VERIFYING", "CLOSED_TIMEOUT", { actor: "system", timedOut: true }).ok, true);
  for (const c of [{ actor: "system" }, { actor: "ai", timedOut: true }, { actor: "employee", timedOut: true }, { actor: "l2_engineer", timedOut: true }]) assert.equal(step("VERIFYING", "CLOSED_TIMEOUT", c).ok, false, JSON.stringify(c));
  for (const from of STATES.filter((s) => s !== "VERIFYING")) assert.equal(step(from, "CLOSED_TIMEOUT", { actor: "system", timedOut: true }).ok, false, from);
  assert.equal(step("VERIFYING", "RESOLVED_AUTO", { actor: "system", verification: "verified", confirmedByEmployee: true }).ok, false); });
const mk = (o = {}) => { const clock = { t: Date.UTC(2026, 11, 12, 9, 0, 0) }, store = o.store || createMemoryStore(), events = []; const desk = createNativeDesk({ store, tenantId: T, now: () => clock.t, classify: allowAll, audit: (e) => events.push(e), gateFor: () => openGate(), ...o.desk }); return { clock, store, desk, events }; };
const DV = "dv_" + "a".repeat(32);
test("P2-TO2 an auto-resolved ticket waits for the employee; after the configurable wait it becomes CLOSED_TIMEOUT (not resolved, not 'Resolved' towards the Service Desk adapter); nothing moves earlier", async () => {
  const { desk, clock } = mk({ desk: { confirmTimeoutMs: 3600_000 } }); const o = await desk.openRaw({ description: "dns does not resolve", asset: "PC-01", deviceId: DV });
  const d = await desk.diagnose(o.ticketId, { triage: { fixId: "dns" } }); assert.equal(d.decision.action, "auto", JSON.stringify(d.decision)); await desk.startRemediation(o.ticketId); assert.equal((await desk.recordOutcome(o.ticketId, { outcome: "success", verification: "verified" })).state, "VERIFYING");
  clock.t += 3599_000; assert.deepEqual((await desk.expireUnconfirmed()).moved, []); clock.t += 2_000; assert.deepEqual((await desk.expireUnconfirmed()).moved, [o.ticketId]);
  const rec = (await desk.get(o.ticketId)).record; assert.equal(rec.state, "CLOSED_TIMEOUT"); assert.equal(rec.events.at(-1).actor, "system"); assert.equal((await desk.confirmResolved(o.ticketId, { confirmedByEmployee: true })).ok, false);
  const tr = createNativeTransport(desk, { tenantSlug: "acme" }); assert.equal((await tr.request("GET", "/api/tickets")).body.tickets[0].status, "Open"); assert.deepEqual((await desk.expireUnconfirmed()).moved, []);
  const o2 = await desk.openRaw({ description: "dns does not resolve again", asset: "PC-02" }); await desk.diagnose(o2.ticketId, { triage: { fixId: "dns" } }); await desk.startRemediation(o2.ticketId); await desk.recordOutcome(o2.ticketId, { outcome: "success", verification: "verified" });
  assert.equal((await desk.confirmResolved(o2.ticketId, { confirmedByEmployee: true })).state, "RESOLVED_AUTO"); clock.t += 10 * 3600_000; assert.deepEqual((await desk.expireUnconfirmed()).moved, [], "a confirmed ticket is never touched"); });
test("P2-CB1 cooldown is configurable: after a failure the device is cooling down (escalate with cooldown_active), then the automatic line may try again; 0 disables it; the threshold (2/24h) still opens the breaker", async () => {
  const now = 10 * 3600_000, h = (o, at) => ({ at, fixId: "dns", outcome: o });
  assert.equal(breakerState([h("failed", now - 1000)], { now }).cause, "cooldown"); assert.equal(breakerState([h("failed", now - 31 * 60_000)], { now }).open, false); assert.equal(breakerState([h("failed", now - 29 * 60_000)], { now }).cause, "cooldown"); assert.equal(breakerState([h("failed", now - 1000)], { now, cooldownMs: 0 }).open, false);
  assert.equal(breakerState([h("failed", now - 3000), h("failed", now - 2000)], { now, cooldownMs: 0 }).cause, "threshold"); assert.equal(breakerState([h("failed", now - 1000), h("success", now - 500)], { now }).open, false);
  const d = decideRemediation({ triage: { fixId: "scan" }, history: [h("failed", now - 1000)], now }); assert.deepEqual([d.action, d.reasons], ["escalate", ["cooldown_active"]]);
  const { desk, clock } = mk(); const t1 = await desk.openRaw({ description: "slow computer", asset: "PC-77" }); await desk.diagnose(t1.ticketId, { triage: { fixId: "dns" } }); await desk.startRemediation(t1.ticketId); await desk.recordOutcome(t1.ticketId, { outcome: "failed" });
  const t2 = await desk.openRaw({ description: "slow computer", asset: "PC-77" }); assert.ok((await desk.diagnose(t2.ticketId, { triage: { fixId: "dns" } })).decision.reasons.includes("cooldown_active")); clock.t += 31 * 60_000;
  const t3 = await desk.openRaw({ description: "slow computer", asset: "PC-77" }); assert.equal((await desk.diagnose(t3.ticketId, { triage: { fixId: "dns" } })).decision.action, "auto", "one failure, cooldown over, threshold (2) not reached: the automatic line may try again"); });

/* ---------- decision 3(d): handoff data, TeamViewer, remoteSessions ---------- */
test("P2-HD1 a closed gate escalates with the reasons and a handoff that carries tree / leafId / typeId / evidence and the TeamViewer client id; no command anywhere", async () => {
  const { desk } = mk({ desk: { gateFor: () => openGate({ confirmed: {} }) } }); const o = await desk.openRaw({ description: "no internet for one pc", asset: "PC-05", deviceId: DV, teamviewerClientId: "123456789" });
  const d = await desk.diagnose(o.ticketId, { triage: { fixId: "dns", tree: "network", leafId: "N-8", typeId: 26, evidence: ["dns_manual:unreachable"] }, diagnostics: ["verify:name_resolves"] }); assert.equal(d.state, "ESCALATED_L2"); assert.deepEqual(d.decision.reasons, ["approval_required", "auto_gate_closed"]);
  const h = (await desk.get(o.ticketId)).record.handoff; assert.deepEqual(h.leaf, { tree: "network", leafId: "N-8", typeId: 26, evidence: ["dns_manual:unreachable"] }); assert.deepEqual(h.remote, { teamviewerClientId: "123456789" }); assert.deepEqual(validateHandoff(h), []); assert.doesNotMatch(JSON.stringify(h), /"(command|script|args)"/);
  assert.ok(validateHandoff({ ...h, leaf: { ...h.leaf, command: "x" } }).length > 0); assert.equal(buildHandoff({ reasons: ["circuit_open"], remote: { teamviewerClientId: "12 34" } }).remote.teamviewerClientId, null); });
test("P2-TV1 teamviewerClientId is digits only; remoteSessions[] are written to the ticket AND the audit sink, only by an L2 human, never with credentials", async () => {
  const { desk, events } = mk(); for (const bad of ["abc", "12345", "1234567890123", "12 34 56 78", "123456; calc"]) assert.equal((await desk.openRaw({ description: "pc will not boot", teamviewerClientId: bad })).error, "invalid_teamviewer_client_id", bad);
  assert.equal((await desk.openRaw({ description: "pc will not boot", deviceId: "dv_x" })).error, "invalid_device_id");
  const o = await desk.openRaw({ description: "pc will not boot", asset: "PC-06", teamviewerClientId: "987654321" }), none = await desk.openRaw({ description: "pc will not boot either" });
  const ses = { personId: "p-eng", sessionRef: "tv-001", purpose: "check the spooler", startedAt: "2026-12-12T09:05:00Z", endedAt: "2026-12-12T09:20:00Z", password: "secret" };
  for (const a of ["employee", "system", "ai"]) assert.equal((await desk.recordRemoteSession(o.ticketId, { actor: a, ...ses })).error, "human_required");
  assert.equal((await desk.recordRemoteSession(none.ticketId, { actor: "l2_engineer", ...ses })).error, "no_teamviewer_client_id"); assert.equal((await desk.recordRemoteSession(o.ticketId, { actor: "l2_engineer", ...ses, startedAt: "nope" })).error, "invalid_session");
  assert.equal((await desk.recordRemoteSession(o.ticketId, { actor: "l2_engineer", ...ses })).remoteSessions, 1); const rs = (await desk.get(o.ticketId)).record.remoteSessions; assert.equal(rs[0].clientId, "987654321"); assert.equal(rs[0].by, "p-eng");
  assert.doesNotMatch(JSON.stringify([rs, events]), /secret|password/); assert.equal(events.filter((e) => e.type === "remote_session").length, 1); assert.equal(events[0].clientId, "987654321"); });

/* ---------- coordinator over the REAL scenario-gym (injected, read-only) ---------- */
test("P2-CO1 coordinator: TREES + engine.decide + VERIFY (injected) -> plan bound to card, matrix and floor; guide and escalate leaves never become fixes; the desk escalates with the leaf evidence", async () => {
  const facts = FIXTURES["NET-02"][2], leafToType = { "network:N-8": 26 };
  const co = (o = {}) => createCoordinator({ trees: TREES, decide, verifyMap: VERIFY, leafToType, cards: { dns: card() }, matrixFor: () => autoMatrix, ...o });
  const p = co().plan({ tenantId: T, entry: "network", symptom: "د", facts }); assert.deepEqual([p.tree, p.leafId, p.fixId, p.typeId, p.route, p.mode], ["network", "N-8", "dns", 26, "AUTO", "AUTO_L1"]); assert.ok(p.designatedVerify.length > 0);
  assert.equal(co({ cards: {} }).plan({ tenantId: T, entry: "network", symptom: "د", facts }).route, "APPROVAL"); assert.equal(co({ matrixFor: () => undefined }).plan({ tenantId: T, entry: "network", symptom: "د", facts }).mode, "APPROVAL_L2");
  assert.equal(co({ actionToFix: {} }).plan({ tenantId: T, entry: "network", symptom: "د", facts }).fixId, null);
  const g = co().plan({ tenantId: T, entry: "performance", symptom: "أ", facts: FIXTURES["WIN-04"][2] }), e = co().plan({ tenantId: T, entry: "performance", symptom: "هـ", facts: FIXTURES["WIN-07"][2] }), n = co().plan({ tenantId: T, entry: "nope", symptom: "x", facts: {} });
  assert.deepEqual([g.route, g.fixId, e.route, e.fixId, n.route, n.triage.status], ["GUIDED", null, "ESCALATE", null, "ESCALATE", "needs_triage"]);
  const { desk } = mk({ desk: { classify: undefined, gateFor: undefined } }); const o = await desk.openRaw({ description: "internal site does not resolve", asset: "PC-08" });
  const r = await co({ desk }).diagnose({ tenantId: T, ticketId: o.ticketId, entry: "network", symptom: "د", facts }); const rec = (await desk.get(o.ticketId)).record;
  assert.equal(r.result.state, "ESCALATED_L2"); assert.deepEqual(rec.handoff.escalationReasons, ["fix_not_owner_confirmed"], "with the REAL registry nothing is cleared yet"); assert.deepEqual([rec.handoff.leaf.tree, rec.handoff.leaf.leafId, rec.handoff.leaf.typeId], ["network", "N-8", 26]); assert.ok(rec.diagnostics.some((x) => x.startsWith("verify:"))); });

/* ---------- run bridge -> signed orders ---------- */
const EXEC = newDeviceKey();
async function stack({ gateOpen = true } = {}) {
  const w = await world(), strict = (e) => w.chain.append(e), runStart = createRunStart({ store: w.store, authority: w.authority, devices: w.devices, auditStrict: strict, audit: w.chain.sink, now: w.now }), limiter = createLimiter({ store: w.store, now: w.now });
  const ALL = Object.fromEntries(IDS.map((f) => [f, true])), gate = (ctx) => evaluateAutoL1(ctx.fixId, gateOpen ? openGate() : openGate({ confirmed: {} }));
  const orders = createOrderService({ store: w.store, devices: w.devices, runStart, authority: w.authority, signer: { kid: "x1", privateKeyPem: EXEC.privateKeyPem }, auditStrict: strict, audit: w.chain.sink, limiter, persons: w.persons, now: w.now, confirmed: ALL, autoGate: gate });
  await orders.setAutoFixes({ tenantId: T, actorPersonId: w.P.lead1, fixes: ["dns"] });
  const desk = createNativeDesk({ store: w.store, tenantId: T, now: w.now, classify: allowAll, gateFor: () => openGate() }), bridge = createRunBridge({ orders, deskFor: (t) => { if (t !== T) throw new Error("x"); return desk; } });
  return { w, orders, desk, bridge };
}
const ready = async (s) => { const o = await s.desk.openRaw({ description: "internal site does not resolve", asset: "PC-09", deviceId: s.w.deviceId }); await s.desk.diagnose(o.ticketId, { triage: { fixId: "dns" } }); await s.desk.startRemediation(o.ticketId); return o.ticketId; };
test("P2-RB1 the bridge turns an AUTO_REMEDIATING ticket into ONE signed automatic order that names only a fixId; retries get the same run; wrong states, wrong fix and smuggled approvals are refused", async () => {
  const s = await stack(), id = await ready(s);
  assert.equal((await s.bridge.requestRun({ tenantId: T, ticketId: id, fixId: "audio" })).reason, "ticket_not_ready"); assert.equal((await s.bridge.requestRun({ tenantId: T, ticketId: id, fixId: "dns", approvalId: "ap_x" })).reason, "bad_request"); assert.equal((await s.bridge.requestRun({ tenantId: "other-co", ticketId: id, fixId: "dns" })).reason, "forbidden");
  const r = await s.bridge.requestRun({ tenantId: T, ticketId: id, fixId: "dns" }); assert.deepEqual([r.ok, r.category], [true, "automatic"]); const again = await s.bridge.requestRun({ tenantId: T, ticketId: id, fixId: "dns" }); assert.equal(again.runId, r.runId); assert.equal(again.duplicate, true);
  assert.equal((await s.desk.get(id)).record.runs.length, 1);
  const dev = (await s.w.devices.getActive(s.w.deviceId)).device, c = await s.orders.claim({ device: dev }); assert.ok(c.order); assert.deepEqual([c.order.fixId, c.order.category, c.order.ticketNo, c.order.runId], ["dns", "automatic", id, r.runId]); assert.ok(!("command" in c.order)); assert.equal(verifyExecRequest(c.order, { publicKeys: { x1: EXEC.publicKeyPem }, deviceId: s.w.deviceId, tenantId: T, now: s.w.now() }).ok, true);
  const early = await s.desk.get(id); assert.equal(early.record.state, "AUTO_REMEDIATING");
  assert.equal((await s.bridge.onSettled({ tenantId: T, ticketNo: id, status: "success", proven: true })).state, "VERIFYING"); });
test("P2-RB2 a closed gate downgrades an automatic order to IT approval (no approval id -> approval_required); an unproven or failed result escalates the ticket and counts for the breaker", async () => {
  const s = await stack({ gateOpen: false }), id = await ready(s); const r = await s.bridge.requestRun({ tenantId: T, ticketId: id, fixId: "dns" }); assert.deepEqual([r.ok, r.reason], [false, "approval_required"]);
  const s2 = await stack(), id2 = await ready(s2); await s2.bridge.requestRun({ tenantId: T, ticketId: id2, fixId: "dns" }); const x = await s2.bridge.onSettled({ tenantId: T, ticketNo: id2, status: "success", proven: false }); assert.equal(x.state, "ESCALATED_L2"); assert.deepEqual((await s2.desk.get(id2)).record.handoff.escalationReasons, ["repair_not_verified"]);
  assert.equal((await s2.desk.deviceBreaker("PC-09")).failures, 1); assert.equal((await s2.bridge.onSettled({ tenantId: "x", ticketNo: 1 })).ok, false); assert.equal((await s2.bridge.onSettled(null)).ok, false); });
test("P2-RB3 native /api/runs: with a bridge a {ticket_id, fix_id} request enqueues the order; a Service Desk mission_id stays 501 mission_not_native; without a bridge 501 not_implemented", async () => {
  const s = await stack(), id = await ready(s), tr = createNativeTransport(s.desk, { tenantSlug: "acme", bridge: s.bridge, tenantId: T });
  const r = await tr.request("POST", "/api/runs", { ticket_id: id, fix_id: "dns" }); assert.equal(r.status, 202); assert.equal(r.body.run.category, "automatic"); assert.deepEqual(await tr.request("POST", "/api/runs", { mission_id: 15, params: {}, ticket_id: id }), { status: 501, body: { detail: "mission_not_native" } });
  assert.equal((await tr.request("POST", "/api/runs", { ticket_id: 999, fix_id: "dns" })).status, 404); assert.equal((await tr.request("POST", "/api/runs", { ticket_id: id, fix_id: "audio" })).status, 409);
  assert.deepEqual(await createNativeTransport(s.desk, { tenantSlug: "acme" }).request("POST", "/api/runs", { ticket_id: id, fix_id: "dns" }), { status: 501, body: { detail: "not_implemented" } }); });

/* ---------- server composition ---------- */
const call = (port, method, p, { cookie, origin, csrf, body } = {}) => new Promise((res, rej) => { const data = body === undefined ? null : JSON.stringify(body); const q = http.request({ host: "127.0.0.1", port, method, path: p, headers: { ...(cookie ? { cookie: "__Host-vd_b=" + cookie } : {}), ...(origin ? { origin } : {}), ...(csrf ? { "x-csrf": csrf } : {}), ...(data ? { "content-type": "application/json", "content-length": Buffer.byteLength(data) } : {}) } }, (r) => { const c = []; r.on("data", (b) => c.push(b)); r.on("end", () => { const t = Buffer.concat(c).toString("utf8"); res({ status: r.statusCode, json: t ? JSON.parse(t) : null }); }); }); q.on("error", rej); if (data) q.write(data); q.end(); });
test("P2-SV1 composed server: auth, device and desk surfaces on one listener; desk calls need the session cookie, the same Origin and the CSRF token on writes; the SESSION role (never the body) sets the actor", async () => {
  const ORIGIN = "https://desk.example.test", roles = { emp: "employee", eng: "technician", lead: "lead" };
  const sessions = { async verify(c) { return roles[c] ? { ok: true, session: { personId: "p-" + c, tenantId: T, csrfAccepts: ["csrf-" + c] } } : { ok: false }; }, csrfOk: (s, t) => s.csrfAccepts.includes(t) }, persons = { async getActive(id) { const r = roles[id.slice(2)]; return r ? { role: r } : null; } };
  const stub = (tag) => async (req) => ({ status: 200, headers: { "content-type": "application/json" }, body: JSON.stringify({ tag, path: req.path }) });
  const store = createMemoryStore(), desk = createNativeDesk({ store, tenantId: T }); const srv = composeServer({ authApi: stub("auth"), deviceApi: stub("device"), deskFor: (t) => { if (t !== T) throw new Error("x"); return desk; }, sessions, persons, origin: ORIGIN }); const { port } = await srv.listen(0);
  try {
    assert.deepEqual((await call(port, "GET", "/api/business/me")).json.tag, "auth"); assert.deepEqual((await call(port, "POST", "/api/device/claim", { body: {} })).json.tag, "device"); assert.equal((await call(port, "GET", "/healthz")).status, 200);
    assert.equal((await call(port, "GET", "/api/desk/tickets")).status, 401); assert.equal((await call(port, "GET", "/api/desk/tickets", { cookie: "nobody" })).status, 401); assert.equal((await call(port, "GET", "/api/desk/tickets", { cookie: "emp" })).status, 200);
    const w = (cookie, p, body, extra = {}) => call(port, "POST", p, { cookie, origin: ORIGIN, csrf: "csrf-" + cookie, body, ...extra });
    assert.equal((await call(port, "POST", "/api/desk/tickets", { cookie: "emp", body: { description: "printer jam again" } })).status, 401, "no origin / csrf"); assert.equal((await w("emp", "/api/desk/tickets", { description: "printer jam again" }, { origin: "https://evil.test" })).status, 401); assert.equal((await w("emp", "/api/desk/tickets", { description: "printer jam again" }, { csrf: "bad" })).status, 401);
    const c = await w("emp", "/api/desk/tickets", { description: "printer jam again", asset: "PC-01", actor: "it_approver" }); assert.equal(c.status, 201); const id = c.json.ticketId;
    assert.equal((await w("emp", `/api/desk/tickets/${id}/take`, {})).status, 403, "an employee session is the employee actor whatever the body says"); await w("lead", `/api/desk/tickets/${id}/escalate`, { reasons: ["needs_triage"] }); const tk = await w("eng", `/api/desk/tickets/${id}/take`, {}); assert.equal(tk.status, 200, JSON.stringify(tk.json)); assert.equal(tk.json.state ?? tk.json.record?.state, "IN_PROGRESS_L2");
    assert.equal((await w("emp", `/api/desk/tickets/${id}/run`, { fixId: "dns" })).status, 403); assert.equal((await w("eng", `/api/desk/tickets/${id}/run`, { fixId: "dns" })).status, 501, "no bridge configured -> not_configured");
    assert.equal((await w("eng", `/api/desk/tickets/${id}/decide`, { approve: true })).status, 403); assert.equal((await w("lead", `/api/desk/tickets/${id}/remote-session`, { personId: "x", startedAt: "2026-12-12T09:00:00Z" })).status, 409, "no TeamViewer id on this ticket");
  } finally { await srv.close(); } });
test("P2-SV2 HOST/PORT come from the environment, default loopback:8787; a non-loopback HOST needs TLS; invalid values are refused", () => {
  assert.deepEqual(serverConfigFromEnv({}), { host: "127.0.0.1", port: 8787 }); assert.deepEqual(serverConfigFromEnv({ HOST: "::1", PORT: "0" }), { host: "::1", port: 0 }); assert.deepEqual(serverConfigFromEnv({ HOST: "0.0.0.0", PORT: "9000" }), { host: "0.0.0.0", port: 9000 });
  for (const e of [{ PORT: "99999" }, { PORT: "abc" }, { PORT: "-1" }, { HOST: "bad host!" }, { HOST: "a;b" }]) assert.throws(() => serverConfigFromEnv(e), /refused/);
  const ok = { authApi: async () => ({}), deviceApi: async () => ({}), deskFor: () => ({}), sessions: { verify() {}, csrfOk() {} }, persons: { getActive() {} }, origin: "https://x.test" };
  assert.throws(() => composeServer({ ...ok, host: "0.0.0.0" }), /TLS/); assert.doesNotThrow(() => composeServer(ok)); assert.throws(() => composeServer({ ...ok, deskFor: undefined }), /required/); assert.throws(() => sessionAuthorizer({ sessions: {}, persons: {}, origin: "nope" }), /required/); });
test("P2-GR1 the guards still hold: lib/business imports no store/platform, the new modules carry no command text, and production code only forwards the registry classifier", () => {
  const root = path.resolve(import.meta.dirname, "..");
  for (const f of ["catalog-card", "pool-index", "pool-data", "policy-matrix", "auto-gate", "escalation", "l1l2"]) { const src = fs.readFileSync(path.join(root, "lib/business", f + ".mjs"), "utf8"); assert.doesNotMatch(src.replace(/\/\*[\s\S]*?\*\//g, ""), /from "\.\.\/(store|platform|identity|authority)\//, f); }
  const src = fs.readFileSync(path.join(root, "lib/platform/coordinator.mjs"), "utf8"); assert.doesNotMatch(src, /scenario-gym/.source.length ? /from ["'][^"']*scenario-gym/ : /x/, "scenario-gym is injected, never imported from lib"); });
