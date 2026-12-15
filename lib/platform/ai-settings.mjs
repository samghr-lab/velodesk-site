/* AI settings (owner order P3b): provider + model per slot (l1 = fast bot and images, l2 = deep analysis, fallback), the mode (DEMO_FREE_AI | ENTERPRISE_PAID_AI) and the API keys.
   Keys are encrypted at rest with lib/store/encrypted-store.mjs (AES-256-GCM) and NEVER leave this module: reads give {hasKey, maskedKey} only.
   PLATFORM OWNER only: there is no "owner" person role, so the owner is an explicit list of personIds from configuration (VD_PLATFORM_OWNERS); an empty list means nobody (fail closed).
   POST /test sends one fixed prompt with no user data to the provider's fixed host (the model name cannot change the host). */
import { createEncryptedStore } from "../store/encrypted-store.mjs";
import { AI_MODES, DEMO_WARNING, createAiAdapter } from "../business/ai-hybrid.mjs";
import { PROVIDER_KINDS, DEFAULT_MODELS, providerFor } from "./ai-providers.mjs";
import { json, parseBody, routeOf, authorized, isPlain } from "./http-util.mjs";

export const AI_SLOTS = Object.freeze(["l1", "l2", "fallback"]);
const KEY = "platform/ai-settings";
const MODEL_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$/, APIKEY_RE = /^[A-Za-z0-9_.-]{16,256}$/;
export const maskKey = (k) => (typeof k !== "string" || !k ? null : k.length >= 12 ? k.slice(0, 3) + "••••" + k.slice(-4) : "••••");
export const platformOwnersFromEnv = (env = process.env) => Object.freeze(String(env.VD_PLATFORM_OWNERS || "").split(",").map((s) => s.trim()).filter((s) => /^pr_[0-9a-f]{32}$/.test(s)));
const EMPTY = () => ({ v: 1, mode: null, acknowledgeUnpaidTerms: false, slots: { l1: null, l2: null, fallback: null }, keys: {} });
const only = (o, keys) => isPlain(o) && Object.keys(o).every((k) => keys.includes(k));

export function createAiSettings({ store, keys, current, fetchImpl, audit = () => {}, now = () => Date.now(), knownTerms = [] } = {}) {
  const enc = createEncryptedStore({ store, keys, current });
  const ev = (type, d) => { try { audit({ type, ts: now(), ...d }); } catch { /* never changes a decision */ } };
  const read = async () => { const e = await enc.get(KEY); return e ? { value: e.value, etag: e.etag } : { value: EMPTY(), etag: null }; };
  const paidOk = (rec, kind) => (kind === "gemini" ? rec.keys.gemini?.billed === true : true);

  /* -> [] or fixed problem codes. Checked on the record that WOULD be stored. */
  function problems(rec) {
    const out = [];
    const used = AI_SLOTS.map((s) => rec.slots[s]).filter(Boolean);
    if (!rec.mode) { if (used.length) out.push("mode_required"); return out; }
    if (!rec.slots.l1) out.push("l1_required");
    for (const s of used) if (!rec.keys[s.provider]?.key) out.push("no_key_for_" + s.provider);
    if (rec.mode === AI_MODES.ENTERPRISE) for (const s of used) if (!paidOk(rec, s.provider)) out.push("gemini_key_not_attested_as_billed");
    if (rec.mode === AI_MODES.DEMO && rec.acknowledgeUnpaidTerms !== true) out.push("acknowledge_unpaid_terms_required");
    return [...new Set(out)];
  }
  const view = (rec) => ({
    mode: rec.mode, warning: rec.mode === AI_MODES.DEMO ? DEMO_WARNING : null, acknowledgeUnpaidTerms: rec.acknowledgeUnpaidTerms === true,
    slots: Object.fromEntries(AI_SLOTS.map((s) => [s, rec.slots[s] ? { provider: rec.slots[s].provider, model: rec.slots[s].model } : null])),
    providers: Object.fromEntries(PROVIDER_KINDS.map((p) => [p, { hasKey: !!rec.keys[p]?.key, maskedKey: maskKey(rec.keys[p]?.key), defaultModel: DEFAULT_MODELS[p], ...(p === "gemini" ? { billed: rec.keys.gemini?.billed === true } : {}) }])),
  });
  async function get() { return view((await read()).value); }

  function apply(rec, patch) {
    if (!only(patch, ["mode", "acknowledgeUnpaidTerms", "slots", "keys"])) return "unknown_field";
    if (patch.mode !== undefined) { if (patch.mode !== null && !Object.values(AI_MODES).includes(patch.mode)) return "bad_mode"; if (patch.mode !== rec.mode) rec.acknowledgeUnpaidTerms = false; rec.mode = patch.mode; }
    if (patch.acknowledgeUnpaidTerms !== undefined) { if (typeof patch.acknowledgeUnpaidTerms !== "boolean") return "bad_acknowledge"; rec.acknowledgeUnpaidTerms = patch.acknowledgeUnpaidTerms; }
    if (patch.keys !== undefined) {
      if (!only(patch.keys, PROVIDER_KINDS)) return "bad_keys";
      for (const [p, v] of Object.entries(patch.keys)) {
        if (v === null) { delete rec.keys[p]; continue; }
        if (!only(v, p === "gemini" ? ["apiKey", "billed"] : ["apiKey"])) return "bad_keys";
        const cur = rec.keys[p] || {};
        if (v.apiKey !== undefined) { if (typeof v.apiKey !== "string" || !APIKEY_RE.test(v.apiKey)) return "bad_api_key"; if (v.apiKey !== cur.key) cur.billed = false; cur.key = v.apiKey; }
        if (v.billed !== undefined) { if (typeof v.billed !== "boolean") return "bad_keys"; cur.billed = v.billed; }
        if (!cur.key) return "bad_api_key";
        rec.keys[p] = cur;
      }
    }
    if (patch.slots !== undefined) {
      if (!only(patch.slots, AI_SLOTS)) return "bad_slots";
      for (const [s, v] of Object.entries(patch.slots)) {
        if (v === null) { rec.slots[s] = null; continue; }
        if (!only(v, ["provider", "model"]) || !PROVIDER_KINDS.includes(v.provider)) return "bad_provider";
        const model = v.model === undefined || v.model === "" ? DEFAULT_MODELS[v.provider] : v.model;
        if (typeof model !== "string" || !MODEL_RE.test(model)) return "bad_model";
        rec.slots[s] = { provider: v.provider, model };
      }
    }
    return null;
  }
  async function put(patch, { actor } = {}) {
    for (let i = 0; i < 5; i++) {
      const cur = await read(), rec = structuredClone(cur.value);
      const bad = apply(rec, patch); if (bad) return { ok: false, error: bad };
      const p = problems(rec); if (p.length) return { ok: false, error: p[0], detail: p };
      rec.updatedBy = actor || null; rec.updatedAt = now();
      if (cur.etag ? await enc.putIfMatch(KEY, rec, cur.etag) : await enc.putIfNew(KEY, rec)) {
        ev("ai_settings_changed", { actor, mode: rec.mode, slots: AI_SLOTS.map((s) => s + "=" + (rec.slots[s] ? rec.slots[s].provider + ":" + rec.slots[s].model : "-")).join(" "), keysChanged: Object.keys(patch.keys || {}).join(",") });
        return { ok: true, settings: view(rec) };
      }
    }
    return { ok: false, error: "conflict" };
  }
  const build = (rec, slot) => providerFor(slot.provider, { apiKey: rec.keys[slot.provider].key, model: slot.model, paid: rec.mode === AI_MODES.ENTERPRISE && rec.keys[slot.provider].billed === true, fetchImpl });
  /* the adapter the bot uses for a slot ("l1" | "l2"; l2 falls back to l1). null = no AI (rules only). Any error -> null, never a throw into the dialogue. */
  async function adapterFor(name = "l1") {
    try {
      const rec = (await read()).value; if (!rec.mode || problems(rec).length) return null;
      const slot = rec.slots[name] || rec.slots.l1, fb = rec.slots.fallback;
      return createAiAdapter({ mode: rec.mode, provider: build(rec, slot), fallback: fb ? build(rec, fb) : null, knownTerms, audit, acknowledgeUnpaidTerms: rec.acknowledgeUnpaidTerms });
    } catch { ev("ai_settings_unusable", { slot: name }); return null; }
  }
  /* {slot} tests the stored setting; {provider, model?, apiKey?} tests a candidate without saving it */
  async function test(body) {
    if (!only(body, ["slot", "provider", "model", "apiKey"])) return { ok: false, error: "unknown_field" };
    const rec = (await read()).value;
    const slot = body.slot !== undefined ? (AI_SLOTS.includes(body.slot) ? rec.slots[body.slot] : null) : { provider: body.provider, model: body.model || DEFAULT_MODELS[body.provider] };
    if (!slot || !PROVIDER_KINDS.includes(slot.provider)) return { ok: false, error: body.slot !== undefined ? "slot_not_configured" : "bad_provider" };
    if (!MODEL_RE.test(String(slot.model))) return { ok: false, error: "bad_model" };
    if (body.apiKey !== undefined && (typeof body.apiKey !== "string" || !APIKEY_RE.test(body.apiKey))) return { ok: false, error: "bad_api_key" };
    const apiKey = body.apiKey || rec.keys[slot.provider]?.key; if (!apiKey) return { ok: false, error: "no_key_for_" + slot.provider };
    const started = now();
    try {
      const out = await providerFor(slot.provider, { apiKey, model: slot.model, fetchImpl }).generate({ prompt: "Connection test. Reply JSON only: {\"ok\":true}" });
      if (!out || typeof out !== "object") throw new Error("ai_bad_output");
      return { ok: true, provider: slot.provider, model: slot.model, ms: now() - started };
    } catch (e) {
      const m = String(e && e.message || "");
      return { ok: false, error: /^ai_http_\d{3}$/.test(m) ? m : e instanceof SyntaxError || m === "ai_bad_output" ? "ai_bad_output" : "ai_unreachable", provider: slot.provider, model: slot.model };
    }
  }
  return { get, put, test, adapterFor };
}

/* GET|PUT /api/admin/ai-settings, POST /api/admin/ai-settings/test */
export function createAdminApi({ settings, authorize, ownerPersonIds = [], stepUp = async () => false } = {}) {   // stepUp(auth) -> true when this session confirmed MFA recently; without one, nothing can be changed or tested
  if (!settings || typeof authorize !== "function") throw new Error("settings and authorize required");
  const owners = new Set(ownerPersonIds);
  return async function handle(req = {}) {
    const route = routeOf(req.path), method = req.method || "GET";
    if (route !== "/api/admin/ai-settings" && route !== "/api/admin/ai-settings/test") return json(404, { error: "not_found" });
    const a = await authorized(authorize, req); if (!a) return json(401, { error: "unauthorized" });
    if (!owners.has(a.personId)) return json(403, { error: "platform_owner_only" });
    try {
      if (method !== "GET" && (await stepUp(a)) !== true) return json(403, { error: "mfa_required" }); // PUT and POST /test (owner order P4)
      if (route.endsWith("/test")) {
        if (method !== "POST") return json(405, { error: "method_not_allowed" });
        const b = parseBody(req.body); if (!b) return json(400, { error: "bad_request" });
        const r = await settings.test(b); return json(r.ok || r.error.startsWith("ai_") ? 200 : 422, r);
      }
      if (method === "GET") return json(200, await settings.get());
      if (method !== "PUT") return json(405, { error: "method_not_allowed" });
      const b = parseBody(req.body); if (!b) return json(400, { error: "bad_request" });
      const r = await settings.put(b, { actor: a.personId }); return r.ok ? json(200, r) : json(r.error === "conflict" ? 409 : 422, r);
    } catch { return json(500, { error: "internal_error" }); }
  };
}
