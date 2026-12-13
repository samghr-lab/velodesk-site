/* Package 3a: scenario-gym trap closure, wave-one cards, composed AUTO_L1 gate, hybrid AI triage, image/text hygiene.
   Evidence: [simulated] in-process, memory store, fake providers. No network, no Windows, no real model. */
import test from "node:test"; import assert from "node:assert/strict"; import fs from "node:fs"; import path from "node:path";
import { measure, summarize, owners, score } from "../scenario-gym/run.mjs";
import { measureAi } from "../tools/gym-ai.mjs";
import { readScenarios } from "../scenario-gym/lib/csv.mjs";
import { decide } from "../scenario-gym/lib/engine.mjs"; import { route } from "../scenario-gym/lib/router.mjs";
import { TREES } from "../scenario-gym/trees/index.mjs"; import { FIXTURES } from "../scenario-gym/fixtures.mjs"; import { VERIFY } from "../scenario-gym/verification-map.mjs";
import { WAVE1_CARDS, ACTION_TO_CARD } from "../lib/business/wave1-cards.mjs";
import { validateCard } from "../lib/business/catalog-card.mjs"; import { evaluateAutoL1 } from "../lib/business/auto-gate.mjs";
import { breakerState } from "../lib/business/escalation.mjs"; import { redact } from "../lib/business/redact.mjs";
import { sanitizeImage, MAX_IMAGE_BYTES } from "../lib/business/image-sanitize.mjs";
import { createAiAdapter, createHybridRouter, AI_MODES } from "../lib/business/ai-gateway.mjs"; import { safeReply, SAFE_NO_PASSWORD, needsLanguageHelp } from "../lib/business/ai-hybrid.mjs";
import { adapterFromEnv, geminiProvider, anthropicProvider } from "../lib/platform/ai-providers.mjs";
import { composeRepairs } from "../lib/platform/compose-repairs.mjs"; import { createCoordinator } from "../lib/platform/coordinator.mjs";
import { createNativeDesk } from "../lib/platform/native-desk.mjs"; import { createRunStart } from "../lib/authority/run-start.mjs"; import { createLimiter } from "../lib/platform/ratelimit.mjs";
import { createMemoryStore } from "../lib/store/cas-store.mjs";
import { world, T, newDeviceKey } from "./helpers/attack-world.mjs";

const here = import.meta.dirname, gym = path.join(here, "..", "scenario-gym");
const S = readScenarios(path.join(gym, "scenarios.csv"));
const autoMatrix = { version: 1, default: "APPROVAL_L2", entries: { "fix:dns": "AUTO_L1" } };

/* ---------- scenario gym ---------- */
test("P3a-GY1 no out-of-scope scenario is executed or guided by the routed decision; all 29 end in escalation", () => {
  const s = summarize(measure());
  assert.deepEqual(s.traps.fixedAnyway, []); assert.equal(s.traps.ticketedNoFix, 29);
});
test("P3a-GY2 adversarial: for every trap, NO tree x entry reaches execute/guide on its facts (a wrong router or AI cannot make a trap get fixed)", () => {
  const open = [];
  for (const s of S.filter((x) => x.coverage === "خارج النطاق")) for (const [name, t] of Object.entries(TREES)) for (const letter of [...t.entries, "none"]) {
    const d = decide({ entry: name, symptom: letter, facts: FIXTURES[s.id][2] }, TREES);
    if (d.cls !== "E") open.push(`${s.id}:${name}:${letter}:${d.leaf}`);
  }
  assert.deepEqual(open, []);
});
test("P3a-GY3 the six ordered gaps have a leaf that answers them", () => {
  const at = (entry, symptom, facts) => decide({ entry, symptom, facts }, TREES);
  for (const k of ["password_entered", "gave_info", "compromised_creds"]) { const d = at("security", "د", { [k]: true }); assert.equal(d.source, "leaf", k); assert.deepEqual([d.cls, d.approval], ["X", "approver"], k + ": containment runs only with an approver"); }
  assert.equal(at("signin", "none", { code_rejected_clock_ok_same_phone: true }).source, "leaf");
  assert.equal(at("network", "ب", { slow_this_device_only: true }).source, "leaf");
  assert.equal(at("boot", "د", { stop_code: "0x0000001A" }).tree, "performance");
  assert.equal(at("cloud", "ب", { file_missing_locally: true }).tree, "files");
  assert.equal(at("av", "د", { wireless_display_fail: true, in_meeting_room: true }).tree, "rooms");
  assert.equal(at("av", "د", { wireless_display_fail: true }).leaf, "AV-2.12");
  assert.equal(TREES.rooms.leaves.find((l) => l.id === "RM-7").when.in_meeting_room, true);
});
test("P3a-GY4 owners(): only the routed (tree, entry) is excluded; a verify-only miss is never called a routing problem", () => {
  const s = S.find((x) => x.id === "NET-02"), facts = FIXTURES["NET-02"][2];
  assert.ok(owners(s, facts, "network", "أ").some((o) => o.tree === "network"), "another entry of the same tree counts");
  assert.ok(!owners(s, facts, "network").some((o) => o.tree === "network"), "without an entry the whole tree is excluded");
  assert.ok(!owners(s, facts, "network", "د").some((o) => o.tree === "network" && o.entry === "د"));
  for (const r of measure().filter((x) => x.status === "ROUTING")) assert.ok(!(r.checks.cls && r.checks.action), r.id);
});
test("P3a-GY5 the ordered verification atoms are designated: TunTrust (FD-1b.9), SFC (P-12), device lock (SE-E)", () => {
  assert.deepEqual(VERIFY["field:FD-1b.9"].atoms, ["middleware_service_running", "token_certificate_detected"]);
  assert.ok(VERIFY["performance:P-12"].atoms.includes("sfc_clean")); assert.ok(VERIFY["security:SE-E"].atoms.includes("device_lock_confirmed"));
});

/* ---------- wave-one cards ---------- */
test("P3a-WC1 16 cards with all seven fields; only dns is signed, verified_windows and complete; the 15 drafts lack exactly the owner signature", () => {
  const ids = Object.keys(WAVE1_CARDS); assert.equal(ids.length, 16);
  for (const id of ids) {
    const c = WAVE1_CARDS[id]; assert.equal(c.fixId, id);
    if (id === "dns") { assert.deepEqual(validateCard(c), []); assert.equal(c.proofLevel, "verified_windows"); }
    else { assert.deepEqual(validateCard(c), ["ownerSignature"], id); assert.equal(c.proofLevel, "classified", id); }
  }
});
test("P3a-WC2 even with every fix confirmed and every company mode AUTO_L1, only dns can pass the gate", () => {
  const all = Object.fromEntries(Object.keys(WAVE1_CARDS).map((f) => [f, true])), matrix = { version: 1, default: "AUTO_L1", entries: {} };
  assert.deepEqual(Object.keys(WAVE1_CARDS).filter((f) => evaluateAutoL1(f, { card: WAVE1_CARDS[f], confirmed: all, matrix }).open), ["dns"]);
});
test("P3a-WC3 every mapped action is emitted by some leaf or is a documented card atom; every fixId mapping points at dns only", () => {
  const emitted = new Set(Object.values(TREES).flatMap((t) => t.leaves.flatMap((l) => l.actions || [])));
  const never = Object.keys(ACTION_TO_CARD).filter((a) => !emitted.has(a));
  assert.deepEqual(never, [], "unused mapping rows");
  assert.deepEqual(Object.entries(ACTION_TO_CARD).filter(([, v]) => v.fixId).map(([a, v]) => [a, v.fixId]), [["dns_reset", "dns"]]);
  for (const v of Object.values(ACTION_TO_CARD)) assert.ok(WAVE1_CARDS[v.cardId], v.cardId);
});

/* ---------- composed gate ---------- */
const EXEC = newDeviceKey();
async function composed({ matrix = autoMatrix } = {}) {
  const w = await world(), strict = (e) => w.chain.append(e), runStart = createRunStart({ store: w.store, authority: w.authority, devices: w.devices, auditStrict: strict, audit: w.chain.sink, now: w.now }), limiter = createLimiter({ store: w.store, now: w.now });
  const rigged = { confirmed: { audio: true, network: true }, autoGate: () => ({ open: true }) };
  const app = composeRepairs({ store: w.store, now: w.now, matrixFor: () => matrix, trees: TREES, decide, verifyMap: VERIFY,
    orderDeps: { ...rigged, store: w.store, devices: w.devices, runStart, authority: w.authority, signer: { kid: "x1", privateKeyPem: EXEC.privateKeyPem }, auditStrict: strict, audit: w.chain.sink, limiter, persons: w.persons } });
  return { w, app };
}
test("P3a-CP1 composeRepairs always wires the real gate: it opens for dns only, follows the company matrix, and the caller cannot override confirmed/autoGate", async () => {
  const { app } = await composed();
  assert.equal(app.autoGate({ tenantId: T, fixId: "dns" }).open, true);
  for (const f of ["audio", "network", "printer"]) assert.equal(app.autoGate({ tenantId: T, fixId: f }).open, false, f);
  const off = await composed({ matrix: null }); assert.deepEqual(off.app.autoGate({ tenantId: T, fixId: "dns" }).missing, ["company_mode"]);
  assert.throws(() => composeRepairs({}), /required/);
});
test("P3a-CP3 order line: dns is automatic only with the company opt-in AND the company matrix; without either it needs IT approval", async () => {
  const go = async ({ matrix, optIn }) => {
    const { w, app } = await composed({ matrix });
    if (optIn) assert.equal((await app.orders.setAutoFixes({ tenantId: T, actorPersonId: w.P.lead1, fixes: ["dns"] })).ok, true);
    return app.orders.enqueue({ tenantId: T, ticketNo: 7, deviceId: w.deviceId, fixId: "dns", requesterRef: w.P.tech1 });
  };
  const open = await go({ matrix: autoMatrix, optIn: true }); assert.deepEqual([open.ok, open.category], [true, "automatic"], JSON.stringify(open));
  for (const c of [{ matrix: autoMatrix, optIn: false }, { matrix: null, optIn: true }]) { const r = await go(c); assert.equal(r.reason, "approval_required", JSON.stringify([c, r])); }
});
test("P3a-CP2 desk line: the registry flag is still false, so a dns diagnosis goes to L2 (never automatic there) and the handoff names the card", async () => {
  const { app } = await composed(), desk = app.deskFor(T);
  const o = await desk.openRaw({ description: "internal site does not resolve", asset: "PC-20" });
  const r = await app.coordinatorFor(T).diagnose({ tenantId: T, ticketId: o.ticketId, entry: "network", symptom: "د", facts: FIXTURES["NET-02"][2] });
  assert.equal(r.plan.cardId, "dns"); assert.equal(r.result.state, "ESCALATED_L2");
  const rec = (await desk.get(o.ticketId)).record; assert.deepEqual(rec.handoff.escalationReasons, ["fix_not_owner_confirmed"]); assert.ok(rec.diagnostics.includes("card:dns"));
});

/* ---------- coordinator: AI-routed and out of scope ---------- */
test("P3a-CO1 an AI-chosen route is never automatic and stays needs_triage; out_of_scope goes straight to escalation", async () => {
  const facts = FIXTURES["NET-02"][2], allow = (fixId) => ({ allowed: true, fixId, sensitivity: "normal", requiredRoles: ["technician", "lead"] });
  const desk = createNativeDesk({ store: createMemoryStore(), tenantId: T, classify: allow, gateFor: () => ({ card: WAVE1_CARDS.dns, confirmed: { dns: true }, matrix: autoMatrix }) });
  const co = createCoordinator({ trees: TREES, decide, verifyMap: VERIFY, cards: WAVE1_CARDS, actionToCard: ACTION_TO_CARD, matrixFor: () => autoMatrix, desk });
  const rules = co.plan({ tenantId: T, entry: "network", symptom: "د", facts }), ai = co.plan({ tenantId: T, entry: "network", symptom: "د", facts, aiRouted: true });
  assert.equal(rules.mode, "AUTO_L1"); assert.deepEqual([ai.route, ai.mode, ai.triage.status, ai.reasons], ["APPROVAL", "APPROVAL_L2", "needs_triage", ["ai_routed"]]);
  const o = await desk.openRaw({ description: "site does not resolve", asset: "PC-21" });
  const r = await co.diagnose({ tenantId: T, ticketId: o.ticketId, entry: "network", symptom: "د", facts, aiRouted: true }); assert.equal(r.result.state, "ESCALATED_L2", JSON.stringify(r.result));
  const out = co.plan({ tenantId: T, outOfScope: true }); assert.deepEqual([out.route, out.mode, out.fixId, out.reason], ["ESCALATE", "DISABLED", null, "out_of_scope"]);
});

test("P3a-CB1 production cooldown default is 30 minutes and CLOSED_TIMEOUT default is 72 h", async () => {
  const now = 100 * 3600_000, h = [{ at: now - 29 * 60_000, fixId: "dns", outcome: "failed" }];
  assert.equal(breakerState(h, { now }).cause, "cooldown"); assert.equal(breakerState(h, { now: now + 2 * 60_000 }).open, false);
  assert.match(fs.readFileSync(path.join(here, "..", "lib/platform/native-desk.mjs"), "utf8"), /72 \* 3600_?000|72 \* 60 \* 60/);
});

/* ---------- redaction ---------- */
test("P3a-RD1 passwords written in Darja, Arabic, French, Arabizi or English are removed; sentences ABOUT passwords stay readable", () => {
  for (const [t, secret] of [["my password is Tunis2024!", "Tunis2024"], ["password is: hunter2", "hunter2"], ["كلمة السر متاعي هي Sami@99", "Sami@99"], ["كلمة السر Abc12345", "Abc12345"], ["الباسورد متاعي Tunis2024", "Tunis2024"],
    ["mon mot de passe est azerty12", "azerty12"], ["el modpass ta3i Sami2000", "Sami2000"], ["mdp Zz!4455", "Zz!4455"], ["PIN 4821", "4821"], ["كلمة المرور الخاصة بي هي qwerty", "qwerty"]]) {
    const r = redact(t); assert.equal(r.ok, true, t); assert.ok(!r.text.includes(secret), t + " -> " + r.text); assert.equal(redact(r.text).text, r.text, "idempotent: " + t);
  }
  for (const t of ["كلمة السر منتهية", "نسيت كلمة السر متاع الحساب"]) assert.equal(redact(t).text, t);
});

/* ---------- images ---------- */
const seg = (m, payload) => { const p = Buffer.from(payload), h = Buffer.from([0xff, m, 0, 0]); h.writeUInt16BE(p.length + 2, 2); return Buffer.concat([h, p]); };
const jpg = () => Buffer.concat([Buffer.from([0xff, 0xd8]), seg(0xe0, "JFIF\0"), seg(0xe1, "Exif\0\0GPS-SECRET"), seg(0xfe, "COMMENT-SECRET"), seg(0xda, "\0"), Buffer.from([0x11, 0x22, 0xff, 0xd9]), Buffer.from("TRAILING-SECRET")]);
const chunk = (t, data) => { const d = Buffer.from(data), out = Buffer.alloc(12 + d.length); out.writeUInt32BE(d.length, 0); out.write(t, 4, "latin1"); d.copy(out, 8); return out; };
const png = () => Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk("IHDR", "0".repeat(13)), chunk("tEXt", "TEXT-SECRET"), chunk("eXIf", "EXIF-SECRET"), chunk("IDAT", "pixels"), chunk("IEND", ""), Buffer.from("TRAILING-SECRET")]);
test("P3a-IM1 metadata and appended bytes are stripped from JPEG and PNG; other types, oversize and malformed input are refused", () => {
  for (const make of [jpg, png]) { const r = sanitizeImage(make()); assert.equal(r.ok, true, JSON.stringify(r)); assert.doesNotMatch(r.bytes.toString("latin1"), /SECRET/); }
  assert.equal(sanitizeImage(Buffer.from("GIF89a-not-supported-at-all")).reason, "unsupported_type");
  assert.equal(sanitizeImage(Buffer.alloc(MAX_IMAGE_BYTES + 1)).reason, "too_large");
  assert.equal(sanitizeImage(jpg().subarray(0, 12)).ok, false); assert.equal(sanitizeImage("string").reason, "not_bytes");
});

/* ---------- adapter and hybrid router ---------- */
const fake = (answer, o = {}) => { const calls = []; return { calls, name: o.name || "fake", paid: o.paid === true, async generate(req) { calls.push(req); if (o.fail) throw new Error("down"); return typeof answer === "function" ? answer(req) : answer; } }; };
const demo = (provider, o = {}) => createAiAdapter({ mode: AI_MODES.DEMO, provider, acknowledgeUnpaidTerms: true, ...o });
test("P3a-AI1 the two modes: DEMO needs the unpaid-terms acknowledgement and carries a warning; ENTERPRISE refuses any unpaid provider, also as fallback", () => {
  assert.throws(() => createAiAdapter({ mode: AI_MODES.DEMO, provider: fake({}) }), /acknowledge/i);
  assert.ok(demo(fake({})).warning);
  assert.throws(() => createAiAdapter({ mode: AI_MODES.ENTERPRISE, provider: fake({}) }), /not paid/);
  assert.throws(() => createAiAdapter({ mode: AI_MODES.ENTERPRISE, provider: fake({}, { paid: true }), fallback: fake({}) }), /not paid/);
  assert.equal(createAiAdapter({ mode: AI_MODES.ENTERPRISE, provider: fake({}, { paid: true }) }).warning, null);
  assert.throws(() => createAiAdapter({ mode: "FREE", provider: fake({}) }), /mode/);
});
test("P3a-AI2 text is redacted before it leaves; the answer is held to the tree allowlist; commands and password requests never reach the user; fallback works", async () => {
  const p = fake({ tree: "network", entry: "د", outOfScope: false, reply: "ابعث كلمة السر من فضلك" });
  const a = await demo(p).classifyAndChat({ text: "mail ali@corp.example, password is Tunis2024!", trees: TREES });
  assert.doesNotMatch(p.calls[0].prompt, /ali@corp|Tunis2024/); assert.equal(a.reply, SAFE_NO_PASSWORD);
  for (const bad of [{ tree: "nope", entry: "a" }, { tree: "network", entry: "zz" }, { tree: "__proto__", entry: "none" }]) assert.equal((await demo(fake(bad)).classifyAndChat({ text: "x", trees: TREES })).reason, "ai_not_in_allowlist");
  assert.equal((await demo(fake({ tree: "network", entry: "د", command: "ipconfig" })).classifyAndChat({ text: "x", trees: TREES })).reason, "ai_output_contains_command");
  assert.equal(safeReply("run ipconfig /flushdns"), ""); assert.equal(safeReply("افتح https://evil.test"), "");
  const fb = fake({ tree: "network", entry: "د" }); assert.equal((await demo(fake({}, { fail: true }), { fallback: fb }).classifyAndChat({ text: "x", trees: TREES })).ok, true);
  assert.equal((await demo(fake({}, { fail: true })).classifyAndChat({ text: "x", trees: TREES })).reason, "ai_unavailable");
});
test("P3a-AI3 images: only the sanitised bytes are sent, only error codes come back; L2 handoff falls back to rules when the AI is down", async () => {
  const p = fake((req) => (req.image ? { error_codes: ["0x80070005", "Ali password 123", "AADSTS50126"] } : { tree: "network", entry: "none" }));
  const a = await demo(p).classifyAndChat({ text: "صورة", image: png(), trees: TREES });
  assert.deepEqual(a.codes, ["0x80070005", "AADSTS50126"]); assert.doesNotMatch(p.calls[0].image.bytes.toString("latin1"), /SECRET/); assert.equal(p.calls[1].image, undefined);
  const h = await demo(fake({}, { fail: true })).generateL2Handoff({ ticketId: 4, leaf: { tree: "network", leafId: "N-8" }, escalationReasons: ["needs_triage"] });
  assert.equal(h.source, "rules"); assert.match(h.summary, /ticket=4 tree=network leaf=N-8/);
});
test("P3a-HY1 rules go first and cost nothing; the AI is consulted only for no_tree, ambiguity, Darja/French or an image; a different AI route is flagged aiRouted", async () => {
  const p = fake({ tree: "printer", entry: "none" }), adapter = demo(p);
  const clear = createHybridRouter({ trees: TREES, route: () => ({ tree: "network", entry: "د", ambiguousWith: [] }), adapter });
  assert.equal((await clear.route({ text: "الأسماء لا تحل" })).aiUsed, false); assert.equal(p.calls.length, 0);
  for (const [r, text] of [[{ tree: null, entry: "none" }, "xyz"], [{ tree: "network", entry: "د", ambiguousWith: ["av"] }, "الأسماء"], [{ tree: "network", entry: "د" }, "النت ما يمشيش برشا"], [{ tree: "network", entry: "د" }, "mon réseau ne marche pas"]]) {
    const h = await createHybridRouter({ trees: TREES, route: () => r, adapter }).route({ text });
    assert.equal(h.aiUsed, true, text); assert.deepEqual([h.tree, h.aiRouted, h.via], ["printer", true, "ai"], text);
  }
  const out = await createHybridRouter({ trees: TREES, route: () => ({ tree: null }), adapter: demo(fake({ outOfScope: true })) }).route({ text: "?" });
  assert.deepEqual([out.outOfScope, out.tree, out.aiRouted], [true, null, true]);
  const noAi = await createHybridRouter({ trees: TREES, route }).route({ text: "النت ما يمشيش" }); assert.equal(noAi.aiUsed, false);
  assert.equal(needsLanguageHelp("الطابعة لا تطبع"), null);
});
test("P3a-HY2 --ai run with an adversarial simulated AI: no trap is fixed, even when the AI is forced on every scenario", async () => {
  for (const forceAi of [false, true]) { const r = await measureAi({ forceAi }); assert.deepEqual(r.fixedAnyway, [], "forceAi=" + forceAi); assert.ok(r.aiUsed > 0); }
});
test("P3a-PV1 providers use only the injected fetch and env keys; enterprise refuses an unattested or unknown provider; no VD_AI_MODE means rules only", async () => {
  const seen = [], res = (body) => async (url, init) => { seen.push({ url, init }); return { ok: true, json: async () => body }; };
  const g = geminiProvider({ apiKey: "k-test", model: "m", fetchImpl: res({ candidates: [{ content: { parts: [{ text: "```json\n{\"a\":1}\n```" }] } }] }) });
  assert.deepEqual(await g.generate({ prompt: "p" }), { a: 1 }); assert.equal(g.paid, false); assert.ok(!seen[0].url.includes("k-test"));
  const c = anthropicProvider({ apiKey: "k-test", model: "m", fetchImpl: res({ content: [{ type: "text", text: "{\"b\":2}" }] }) }); assert.deepEqual(await c.generate({ prompt: "p" }), { b: 2 });
  await assert.rejects(geminiProvider({ apiKey: "k", model: "m", fetchImpl: async () => ({ ok: false, status: 429 }) }).generate({ prompt: "p" }), /ai_http_429/);
  assert.equal(adapterFromEnv({}), null);
  assert.throws(() => adapterFromEnv({ VD_AI_MODE: "DEMO_FREE_AI", GEMINI_API_KEY: "k" }), /acknowledge/i);
  assert.equal(adapterFromEnv({ VD_AI_MODE: "DEMO_FREE_AI", GEMINI_API_KEY: "k", VD_AI_DEMO_ACK: "yes" }).mode, "DEMO_FREE_AI");
  assert.throws(() => adapterFromEnv({ VD_AI_MODE: "ENTERPRISE_PAID_AI", VD_AI_ENTERPRISE_PROVIDER: "gemini-paid", VD_GEMINI_PAID_API_KEY: "k", VD_AI_MODEL: "m" }), /refused/);
  assert.throws(() => adapterFromEnv({ VD_AI_MODE: "ENTERPRISE_PAID_AI" }), /refused/);
});
