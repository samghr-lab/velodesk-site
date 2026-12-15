/* The employee's bot (owner order P3b): POST /api/bot/message.
     text (+ optional screenshot) -> redact.mjs + metadata stripped (the image is used once and never stored) -> ai-hybrid with the owner's provider settings
     -> a ticket, then: READ-ONLY probes on the employee's OWN device -> TREES on the facts the DEVICE proved -> GUIDED steps | the AUTO_L1 line | L2.
   What the client can never choose: the device (ownership registry), facts, a fix, a tree. The AI can only suggest a tree; an AI-chosen route stays non-automatic unless the device's own
   readings alone satisfy a leaf's conditions (provenDecision). A yes/no answer of the employee can only select a GUIDED leaf, never an execution. The employee's "solved / still broken" is the only thing that can close the GUIDED or automatic line. */
import crypto from "node:crypto";
import { scopedStore } from "../store/tenant-store.mjs";
import { redact } from "../business/redact.mjs";
import { sanitizeImage } from "../business/image-sanitize.mjs";
import { createHybridRouter, SAFE_NO_PASSWORD, AI_MODES } from "../business/ai-hybrid.mjs";
import { probesForRoute, provenDecision } from "../business/probe-contract.mjs";
import { companyMode, DEFAULT_MATRIX } from "../business/policy-matrix.mjs";
import { createLimiter } from "./ratelimit.mjs";
import { guideSteps, guideCandidates } from "./guide-texts.mjs";
import { json, parseBody, routeOf, authorized } from "./http-util.mjs";

export const BOT_LIMITS = Object.freeze({ textChars: 2000, imageBytes: 2 * 1024 * 1024, bodyBytes: 3 * 1024 * 1024, perPersonPerHour: 30 });
const CONV = /^bc_[0-9a-f]{32}$/;
const REPLY = Object.freeze({
  probing: "وصلني طلبك. أقوم الآن بفحص للقراءة فقط على جهازك، ولن يتغير فيه شيء. أعد السؤال عن الحالة بعد دقيقة.",
  guided: "جرّب هذه الخطوات، ثم أخبرني: تصلّحت أم ما زالت المشكلة؟",
  auto: "المشكلة مثبتة بقراءات جهازك والإصلاح مسموح به في سياسة شركتك. أرسلت طلب التنفيذ إلى جهازك، وسأطلب منك التأكيد بعد وصول نتيجته.",
  verifying: "تم الإصلاح والتحقق منه. هل تصلّحت المشكلة عندك؟",
  l2: "أحلت طلبك إلى مختص مع ما جمعته من معلومات، فلا داعي لإعادة الشرح.",
  solved: "يسعدني أن المشكلة انتهت. أغلقت الطلب.",
  busy: "طلبك قيد المعالجة.",
});

export function createBot({ store, deskFor, coordinatorFor, bridge = null, probes, ownership, devices, trees, decide, routeText, settings = null, fallbackAdapter = null, matrixFor = () => DEFAULT_MATRIX, knownTerms = [], limiter = null, now = () => Date.now(), audit = () => {} } = {}) {
  for (const [k, v] of Object.entries({ store, deskFor, coordinatorFor, probes, ownership, devices, trees, decide, routeText })) if (!v) throw new Error(k + " required");
  const ev = (type, d) => { try { audit({ type, ts: now(), ...d }); } catch { /* never changes a decision */ } };
  const s = (t) => scopedStore(store, t);
  const rate = limiter || createLimiter({ store, now }); // never unmetered: every message may cost a model call and a ticket
  const no = (status, error) => ({ ok: false, status, error });
  const adapterFor = async (slot) => (settings ? await settings.adapterFor(slot) : null) || fallbackAdapter;

  async function save(tenantId, conv, patch) {
    for (let i = 0; i < 10; i++) { const e = await s(tenantId).get("bot/" + conv.id); if (!e) return conv; const v = { ...e.value, ...patch, updatedAt: now() }; if (await s(tenantId).putIfMatch("bot/" + conv.id, v, e.etag)) return v; }
    return conv;
  }
  async function deviceOf(tenantId, personId) {
    for (const id of await ownership.devicesOf(tenantId, personId)) { const d = await devices.getActive(id); if (d.ok && d.device.tenantId === tenantId) return id; }
    return null;
  }
  const view = (conv, extra = {}) => ({ ok: true, status: 200, conversationId: conv.id, ticketId: conv.ticketId, phase: conv.phase, ...extra });

  async function toL2(tenantId, conv, desk) {
    const g = await desk.get(conv.ticketId);
    if (g.ok && g.record.handoff) {
      let note = null; try { const ad = await adapterFor("l2"); note = ad ? await ad.generateL2Handoff(g.record.handoff) : null; } catch { note = null; } // the handoff is complete without the AI
      if (note) await desk.noteSummary(conv.ticketId, note);
    }
    return save(tenantId, conv, { phase: "waiting_l2" });
  }
  async function escalate(tenantId, conv, desk, reason) { await desk.escalate(conv.ticketId, [reason], "system"); return toL2(tenantId, conv, desk); }

  /* decide what happens to a ticket in state NEW. facts = ONLY what a probe returned (possibly nothing) */
  async function resolve(tenantId, conv, facts) {
    const desk = deskFor(tenantId), matrix = await matrixFor(tenantId), co = coordinatorFor(tenantId);
    const proven = provenDecision({ trees, decide, tree: conv.tree, entry: conv.entry, probeFacts: facts });
    const input = conv.outOfScope || !conv.tree ? { outOfScope: true } : { entry: conv.tree, symptom: conv.entry, facts: { ...facts }, aiRouted: conv.aiRouted && !proven };
    const plan = co.plan({ tenantId, ...input, matrix });
    const lines = [`tree=${plan.tree || "-"} leaf=${plan.leafId || "-"} class=${plan.cls}`, ...(plan.cardId ? ["card:" + plan.cardId] : []), ...(conv.aiRouted ? [proven ? "ai_routed:proven_by_probe" : "ai_routed:unproven"] : []), ...Object.entries(facts).map(([k, v]) => "probe:" + k + "=" + v), ...plan.designatedVerify.map((a) => "verify:" + a), ...plan.evidence.map((x) => "evidence:" + x), ...(conv.codes || []).map((c) => "error_code:" + c)];
    if (plan.route === "GUIDED" && companyMode(matrix, { tree: plan.tree, leafId: plan.leafId, typeId: plan.typeId }) !== "DISABLED") {
      const g = await desk.startGuided(conv.ticketId, { triage: plan.triage, diagnostics: lines }); if (!g.ok) return { conv, extra: { reply: REPLY.busy } };
      const leaf = trees[plan.tree]?.leaves.find((l) => l.id === plan.leafId), steps = guideSteps(leaf ? leaf.actions : []);
      conv = await save(tenantId, conv, { phase: "guided", steps });
      return { conv, extra: { reply: REPLY.guided, steps } };
    }
    /* nothing matched on the device's readings: ask about the observations a GUIDED leaf needs */
    if (!conv.asked && !conv.outOfScope && plan.route === "ESCALATE" && plan.reasons[0] !== "leaf_escalates") {
      const questions = guideCandidates(trees, conv.tree, conv.entry, facts);
      if (questions.length) { conv = await save(tenantId, conv, { phase: "asking", asked: true, questions, at: 0, facts }); return { conv, extra: { reply: questions[0].question, answers: ["yes", "no"] } }; }
    }
    const r = await desk.diagnose(conv.ticketId, { triage: plan.triage, diagnostics: lines });
    if (!r.ok) return { conv, extra: { reply: REPLY.busy } };
    if (r.state !== "DIAGNOSING") return { conv: await toL2(tenantId, conv, desk), extra: { reply: REPLY.l2 } };
    /* the desk decided "auto" (gate open). Without a device or a bridge nothing can run: a person takes it */
    if (!bridge || !conv.deviceId || !plan.fixId) return { conv: await escalate(tenantId, conv, desk, "needs_triage"), extra: { reply: REPLY.l2 } };
    const st = await desk.startRemediation(conv.ticketId);
    if (!st.ok || st.state !== "AUTO_REMEDIATING") return { conv: await toL2(tenantId, conv, desk), extra: { reply: REPLY.l2 } };
    const run = await bridge.requestRun({ tenantId, ticketId: conv.ticketId, fixId: plan.fixId, requesterRef: conv.personId });
    if (!run.ok || run.category !== "automatic") {
      ev("bot_auto_not_run", { tenantId, ticketId: conv.ticketId, reason: run.reason || run.category });
      await desk.recordOutcome(conv.ticketId, { outcome: "inconclusive", verification: "not_verified" });
      return { conv: await toL2(tenantId, conv, desk), extra: { reply: REPLY.l2 } };
    }
    return { conv: await save(tenantId, conv, { phase: "auto" }), extra: { reply: REPLY.auto } };
  }

  async function open({ tenantId, personId, text, image }) {
    if (typeof text !== "string" || text.trim().length < 5 || text.length > BOT_LIMITS.textChars) return no(422, "bad_text");
    let bytes = null;
    const adapter = await adapterFor("l1");
    if (image !== undefined && image !== null && adapter?.mode !== AI_MODES.ENTERPRISE) return no(422, "image_disabled"); // screenshots leave only under ENTERPRISE_PAID_AI (owner decision P4); refused before decoding
    if (image !== undefined && image !== null) {
      if (typeof image !== "string" || image.length > Math.ceil(BOT_LIMITS.imageBytes / 3) * 4 + 4 || !/^[A-Za-z0-9+/]+={0,2}$/.test(image)) return no(422, "bad_image");
      const clean = sanitizeImage(Buffer.from(image, "base64")); if (!clean.ok || clean.bytes.length > BOT_LIMITS.imageBytes) return no(422, "bad_image");
      bytes = clean.bytes;
    }
    const red = redact(text, { knownTerms }); if (!red.ok) return no(422, "text_refused");
    const router = createHybridRouter({ trees, route: routeText, adapter });
    const r = await router.route({ text: red.text, image: bytes }); bytes = null;
    const desk = deskFor(tenantId), deviceId = await deviceOf(tenantId, personId);
    const made = await desk.openRaw({ description: red.text, category: "Other", asset: deviceId, deviceId, requester: { personId }, channel: "Bot", openedBy: personId });
    if (!made.ok) return no(422, made.error);
    let conv = { id: "bc_" + crypto.randomBytes(16).toString("hex"), tenantId, personId, ticketId: made.ticketId, deviceId, tree: r.tree, entry: r.entry, aiRouted: r.aiRouted === true, outOfScope: r.outOfScope === true, codes: (r.codes || []).slice(0, 5), phase: "new", probeUntil: null, createdAt: now(), updatedAt: now() };
    await s(tenantId).putIfNew("bot/" + conv.id, conv); await s(tenantId).putIfNew("botticket/" + conv.ticketId, { conversationId: conv.id });
    const note = [...(red.text.includes("[SECRET]") ? [SAFE_NO_PASSWORD] : []), ...(r.reply ? [r.reply] : [])];
    const ids = deviceId && !conv.outOfScope && conv.tree ? probesForRoute(trees, conv.tree, conv.entry) : [];
    if (ids.length) {
      const q = await probes.request({ tenantId, ticketId: conv.ticketId, deviceId, probes: [...ids, "teamviewer_client_id"] });
      if (q.ok) { conv = await save(tenantId, conv, { phase: "probing", probeUntil: now() + 10 * 60_000 }); return view(conv, { reply: REPLY.probing, notes: note }); }
    }
    const out = await resolve(tenantId, conv, {});
    return view(out.conv, { ...out.extra, notes: note });
  }

  /* probe-service listener: the device answered */
  async function onProbeFacts({ tenantId, ticketId, deviceId, facts }) {
    const link = await s(tenantId).get("botticket/" + ticketId); if (!link) return;
    const e = await s(tenantId).get("bot/" + link.value.conversationId); if (!e || e.value.phase !== "probing" || e.value.deviceId !== deviceId) return;
    const { teamviewer_client_id: tv, ...treeFacts } = facts;
    if (tv) await deskFor(tenantId).noteClientId(ticketId, tv);
    await resolve(tenantId, e.value, treeFacts);
  }

  /* "yes" to a question: the leaf is accepted only if the engine, on probe facts + that answer, really lands on a GUIDED leaf */
  async function reply(tenantId, conv, yes) {
    const desk = deskFor(tenantId), q = conv.questions[conv.at];
    if (yes) {
      const d = decide({ entry: conv.tree, symptom: conv.entry, facts: { ...conv.facts, ...q.set } }, trees);
      if (d.source === "leaf" && !d.reason && d.cls === "G" && companyMode(await matrixFor(tenantId), { tree: d.tree, leafId: d.leaf }) !== "DISABLED") {
        const lines = [`tree=${d.tree} leaf=${d.leaf} class=G`, ...Object.entries(conv.facts).map(([k, v]) => "probe:" + k + "=" + v), ...Object.keys(q.set).map((k) => "employee_says:" + k)];
        const g = await desk.startGuided(conv.ticketId, { triage: { status: "decided", tree: d.tree, leafId: d.leaf, evidence: [] }, diagnostics: lines }); if (!g.ok) return view(conv, { reply: REPLY.busy });
        const steps = guideSteps(d.actions); conv = await save(tenantId, conv, { phase: "guided", steps });
        return view(conv, { reply: REPLY.guided, steps });
      }
    }
    if (!yes && conv.at + 1 < conv.questions.length) { conv = await save(tenantId, conv, { at: conv.at + 1 }); return view(conv, { reply: conv.questions[conv.at].question, answers: ["yes", "no"] }); }
    const out = await resolve(tenantId, { ...conv, asked: true }, conv.facts); return view(out.conv, out.extra);
  }

  async function answer({ tenantId, personId, conversationId, action }) {
    if (!CONV.test(conversationId || "")) return no(404, "not_found");
    const e = await s(tenantId).get("bot/" + conversationId); if (!e || e.value.personId !== personId) return no(404, "not_found");
    let conv = e.value; const desk = deskFor(tenantId), g = await desk.get(conv.ticketId); if (!g.ok) return no(404, "not_found");
    const state = g.record.state;
    if (action === "status") {
      if (conv.phase === "probing" && state === "NEW") {
        if (now() < conv.probeUntil) return view(conv, { reply: REPLY.probing });
        const out = await resolve(tenantId, conv, {}); return view(out.conv, out.extra); // the device did not answer: decide without facts
      }
      if (conv.phase === "asking" && state === "NEW") return view(conv, { reply: conv.questions[conv.at].question, answers: ["yes", "no"] });
      if (state === "ESCALATED_L2" && conv.phase !== "waiting_l2") conv = await toL2(tenantId, conv, desk);
      const reply = state === "VERIFYING" ? REPLY.verifying : conv.phase === "guided" ? REPLY.guided : ["ESCALATED_L2", "PENDING_APPROVAL", "IN_PROGRESS_L2"].includes(state) ? REPLY.l2 : ["RESOLVED_AUTO", "RESOLVED_GUIDED", "RESOLVED_L2", "CLOSED"].includes(state) ? REPLY.solved : REPLY.busy;
      return view(conv, { reply, state, ...(conv.phase === "guided" ? { steps: conv.steps } : {}) });
    }
    if (action === "yes" || action === "no") return conv.phase === "asking" && state === "NEW" ? reply(tenantId, conv, action === "yes") : no(409, "nothing_to_answer");
    if (action !== "solved" && action !== "still_broken") return no(400, "bad_action");
    let r;
    if (conv.phase === "guided" && state === "DIAGNOSING") r = action === "solved" ? await desk.confirmGuided(conv.ticketId) : await desk.escalate(conv.ticketId, ["employee_rejected"], "system");
    else if (state === "VERIFYING") r = action === "solved" ? await desk.confirmResolved(conv.ticketId, { confirmedByEmployee: true }) : await desk.rejectResolution(conv.ticketId);
    else return no(409, "nothing_to_confirm");
    if (!r.ok) return no(409, r.error);
    conv = action === "solved" ? await save(tenantId, conv, { phase: "closed" }) : await toL2(tenantId, conv, desk);
    return view(conv, { reply: action === "solved" ? REPLY.solved : REPLY.l2 });
  }

  async function handle({ tenantId, personId, body }) {
    if (!Object.keys(body).every((k) => ["action", "conversationId", "text", "image"].includes(k))) return no(400, "unknown_field");
    const action = body.action === undefined ? "message" : body.action;
    { const l = await rate.hit(action === "status" ? "bot-status" : "bot", tenantId + "|" + personId, { max: action === "status" ? BOT_LIMITS.perPersonPerHour * 20 : BOT_LIMITS.perPersonPerHour, windowMs: 3600_000 }); if (!l.ok) return no(429, "rate_limited"); }
    return action === "message" ? open({ tenantId, personId, text: body.text, image: body.image }) : answer({ tenantId, personId, conversationId: body.conversationId, action });
  }
  return { handle, onProbeFacts };
}

export function createBotApi({ bot, authorize } = {}) {
  if (!bot || typeof authorize !== "function") throw new Error("bot and authorize required");
  return async function handle(req = {}) {
    if (routeOf(req.path) !== "/api/bot/message") return json(404, { error: "not_found" });
    const a = await authorized(authorize, req); if (!a) return json(401, { error: "unauthorized" });
    if (req.method !== "POST") return json(405, { error: "method_not_allowed" });
    if (a.actor !== "employee") return json(403, { error: "employee_only" });
    if (typeof req.body === "string" && req.body.length > BOT_LIMITS.bodyBytes) return json(413, { error: "too_large" });
    const b = parseBody(req.body); if (!b) return json(400, { error: "bad_request" });
    try { const { ok, status, ...out } = await bot.handle({ tenantId: a.tenantId, personId: a.personId, body: b }); return json(status, { ok, ...out }); }
    catch { return json(500, { error: "internal_error" }); }
  };
}
