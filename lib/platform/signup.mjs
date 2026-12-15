/* Self sign-up and subscriptions (owner order P5). A request is DATA ONLY: it creates no company, no person, no trust. The platform owner accepts or rejects it; acceptance (needs MFA step-up) is what creates the company
   (owner-signed record, same path as /app/onboard) and starts a trial. The applicant polls with a status code (only its hash is stored) and receives the lead's one-time activation code ONCE, after acceptance.
   Subscription states: TRIAL (until trialEndsAt) | ACTIVE | SUSPENDED | REJECTED. An expired trial counts as EXPIRED. A company that is not entitled cannot use sessions or devices; the owner's own company always is.
   No billing exists: ACTIVE is set by the owner by hand. */
import crypto from "node:crypto";
import { json, parseBody, routeOf, authorized } from "./http-util.mjs";
import { LOGIN_RE } from "./accounts.mjs";

export const SUB = Object.freeze({ TRIAL: "TRIAL", ACTIVE: "ACTIVE", SUSPENDED: "SUSPENDED" });
const DAY = 86_400_000, MAX_PENDING = 200, MAX_TRIAL_DAYS = 90;
const h = (s) => crypto.createHash("sha256").update(String(s)).digest("hex");
const clip = (v, n) => String(v ?? "").replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, n);
const slug = (s) => String(s).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40);

export function createSignup({ store, now = () => Date.now(), companies, accounts, signRecord, limiter, audit = () => {}, ownerTenantId } = {}) {
  if (!store || !companies || !accounts || typeof signRecord !== "function" || !limiter) throw new Error("store, companies, accounts, signRecord and limiter required");
  const ev = (type, d) => { try { audit({ type, ts: now(), ...d }); } catch { /* never changes a decision */ } };
  const rk = (id) => "signup/" + id, sk = (t) => "sub/" + t, ck = (c) => "signupcode/" + h(c);
  async function cas(key, fn) { for (let i = 0; i < 10; i++) { const e = await store.get(key); if (!e) return null; const v = fn(structuredClone(e.value)); if (!v) return null; if (await store.putIfMatch(key, v, e.etag)) return v; } return null; }
  const all = async () => (await store.list("signup/")).map((e) => e.value);
  const effective = (s) => (!s ? null : s.state === SUB.TRIAL && now() >= s.trialEndsAt ? "EXPIRED" : s.state);
  const view = (r) => ({ id: r.id, company: r.company, contact: r.contact, email: r.email, login: r.login, status: r.status, createdAt: r.createdAt, tenantId: r.tenantId || null, reason: r.reason || null });
  return {
    effective,
    /* a company without a subscription record (created by the owner by hand) is treated as ACTIVE; the owner's own company always is */
    async entitled(tenantId) { if (tenantId === ownerTenantId) return true; const s = await store.get(sk(tenantId)); return !s || ["TRIAL", "ACTIVE"].includes(effective(s.value)); },
    async submit({ company, contact, email, login, ip }) {
      const c = clip(company, 80), n = clip(contact, 80), m = clip(email, 120), l = String(login || "").trim().toLowerCase();
      if (c.length < 2 || n.length < 2 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(m) || !LOGIN_RE.test(l) || !slug(c)) return { ok: false, reason: "bad_request" };
      const lim = await limiter.hit("signup", String(ip || "unknown"), { max: 5, windowMs: 3600_000 }); if (!lim.ok) return { ok: false, reason: "rate_limited" };
      if ((await all()).filter((r) => r.status === "pending").length >= MAX_PENDING) return { ok: false, reason: "busy" };
      const id = "sg_" + crypto.randomBytes(8).toString("hex"), code = crypto.randomBytes(18).toString("base64url");
      await store.putIfNew(rk(id), { id, company: c, contact: n, email: m, login: l, status: "pending", createdAt: now(), codeHash: h(code), tenantId: null, activationCode: null });
      await store.putIfNew(ck(code), { id }); ev("signup_requested", { id });
      return { ok: true, id, statusCode: code };
    },
    async status(code) {
      if (typeof code !== "string" || code.length > 100) return { ok: false, reason: "not_found" };
      const c = await store.get(ck(code)); if (!c) return { ok: false, reason: "not_found" };
      const e = await store.get(rk(c.value.id)); if (!e) return { ok: false, reason: "not_found" };
      const r = e.value, out = { ok: true, status: r.status, company: r.company, login: r.login };
      if (r.status === "accepted") {
        const s = await store.get(sk(r.tenantId)); out.trialEndsAt = s?.value.trialEndsAt ? new Date(s.value.trialEndsAt).toISOString() : null; out.subscription = s ? effective(s.value) : null;
        if (r.activationCode) { out.activationCode = r.activationCode; await cas(rk(r.id), (x) => ({ ...x, activationCode: null })); } // shown once
      }
      if (r.status === "rejected") out.reason = r.reason;
      return out;
    },
    async list() { return (await all()).sort((a, b) => b.createdAt - a.createdAt).map(view); },
    async decide({ id, decision, trialDays = 14, reason, actor }) {
      const e = await store.get(rk(id)); if (!e) return { ok: false, reason: "not_found" };
      if (e.value.status !== "pending") return { ok: false, reason: "already_decided" };
      if (decision === "reject") { const v = await cas(rk(id), (x) => (x.status === "pending" ? { ...x, status: "rejected", reason: clip(reason, 200) || null } : null)); if (!v) return { ok: false, reason: "conflict" }; ev("signup_rejected", { id, actor }); return { ok: true, status: "rejected" }; }
      if (decision !== "accept" || !Number.isInteger(trialDays) || trialDays < 1 || trialDays > MAX_TRIAL_DAYS) return { ok: false, reason: "bad_request" };
      const r = e.value, tenantId = slug(r.company) + "-" + crypto.randomBytes(2).toString("hex");
      const { record, signature } = signRecord({ tenantId, name: r.company, leadName: r.contact });
      const made = await companies.create(record, signature); if (!made.ok) return { ok: false, reason: made.reason };
      const inv = await accounts.invite({ tenantId, personId: made.firstLeadPersonId, login: r.login, actor });
      if (!inv.ok) return { ok: false, reason: "invite_" + inv.reason, tenantId };
      await store.putIfNew(sk(tenantId), { tenantId, state: SUB.TRIAL, trialEndsAt: now() + trialDays * DAY, startedAt: now() });
      const v = await cas(rk(id), (x) => (x.status === "pending" ? { ...x, status: "accepted", tenantId, activationCode: inv.activationCode } : null)); if (!v) return { ok: false, reason: "conflict" };
      ev("signup_accepted", { id, tenantId, actor, trialDays }); return { ok: true, status: "accepted", tenantId, trialEndsAt: new Date(now() + trialDays * DAY).toISOString() };
    },
    async subscriptions() {
      const out = [];
      for (const e of await store.list("sub/")) { const s = e.value, c = await companies.get?.(s.tenantId); out.push({ tenantId: s.tenantId, name: c?.name || null, state: s.state, effective: effective(s), trialEndsAt: s.trialEndsAt ? new Date(s.trialEndsAt).toISOString() : null }); }
      return out;
    },
    /* owner: activate | suspend | resume (back to ACTIVE) | extend {days} | end-trial */
    async setSubscription({ tenantId, action, days, actor }) {
      if (tenantId === ownerTenantId) return { ok: false, reason: "owner_company" };
      const e = await store.get(sk(tenantId)); if (!e) return { ok: false, reason: "not_found" };
      const v = await cas(sk(tenantId), (s) => {
        if (action === "activate" || action === "resume") return { ...s, state: SUB.ACTIVE, trialEndsAt: null };
        if (action === "suspend" || action === "end-trial") return { ...s, state: SUB.SUSPENDED };
        if (action === "extend" && Number.isInteger(days) && days >= 1 && days <= MAX_TRIAL_DAYS) return { ...s, state: SUB.TRIAL, trialEndsAt: Math.max(now(), s.trialEndsAt || 0) + days * DAY };
        return null;
      });
      if (!v) return { ok: false, reason: "bad_request" };
      ev("subscription_changed", { tenantId, action, actor }); return { ok: true, state: v.state, effective: effective(v) };
    },
  };
}

/* /api/signup: POST (public, Origin-checked) {company, contact, email, login} | GET ?code=... (status). Owner only: GET /list, POST /decide, GET /subscriptions, POST /subscription (all but the reads need step-up). */
export function createSignupApi({ service, authorize, ownerPersonIds = [], stepUp = async () => false, origins } = {}) {
  if (!service || typeof authorize !== "function" || !origins) throw new Error("service, authorize and origins required");
  const owners = new Set(ownerPersonIds);
  return async function handle(req = {}) {
    const route = routeOf(req.path), m = req.method || "GET";
    try {
      if (route === "/api/signup") {
        if (m === "GET") { const r = await service.status(req.query?.code); return json(r.ok ? 200 : 404, r.ok ? r : { error: "not_found" }); }
        if (m !== "POST") return json(405, { error: "method_not_allowed" });
        if (!origins.includes(req.headers?.origin)) return json(403, { error: "bad_origin" });
        const b = parseBody(req.body); if (!b || !Object.keys(b).every((k) => ["company", "contact", "email", "login"].includes(k))) return json(400, { error: "bad_request" });
        const r = await service.submit({ ...b, ip: req.ip }); return r.ok ? json(201, r) : json(r.reason === "rate_limited" ? 429 : r.reason === "busy" ? 503 : 400, { error: r.reason });
      }
      if (!["/api/signup/list", "/api/signup/decide", "/api/signup/subscriptions", "/api/signup/subscription"].includes(route)) return json(404, { error: "not_found" });
      const a = await authorized(authorize, req); if (!a) return json(401, { error: "unauthorized" });
      if (!owners.has(a.personId)) return json(403, { error: "platform_owner_only" });
      if (route === "/api/signup/list" && m === "GET") return json(200, { requests: await service.list() });
      if (route === "/api/signup/subscriptions" && m === "GET") return json(200, { subscriptions: await service.subscriptions() });
      if (m !== "POST") return json(405, { error: "method_not_allowed" });
      if ((await stepUp(a)) !== true) return json(403, { error: "mfa_required" });
      const b = parseBody(req.body); if (!b) return json(400, { error: "bad_request" });
      const r = route.endsWith("/decide") ? await service.decide({ id: b.id, decision: b.decision, trialDays: b.trialDays === undefined ? 14 : b.trialDays, reason: b.reason, actor: a.personId }) : await service.setSubscription({ tenantId: b.tenantId, action: b.action, days: b.days, actor: a.personId });
      return r.ok ? json(200, r) : json(r.reason === "not_found" ? 404 : r.reason === "conflict" || r.reason === "already_decided" ? 409 : 422, { ok: false, error: r.reason });
    } catch { return json(500, { error: "internal_error" }); }
  };
}
