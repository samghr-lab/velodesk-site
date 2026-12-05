/* S1: the login flow, as one place that decides. Entra tenant -> company comes ONLY from the owner-signed binding; the person comes ONLY from the company's own records.
   BIZ-001 (found by the audit of the earlier build): a login that CREATED the person and then refused let the second attempt through. Here the refusal path is read-only:
   with auto-provisioning OFF (default) only an already provisioned person gets a session, on the first AND on every later attempt; with it ON the only role ever created is `employee`.
   Pending logins (state, nonce, PKCE verifier) live in the CAS store, not in memory (serverless instances differ between /login and /callback), are single use and expire.
   Evidence level: [simulated] with an in-process identity provider. No real Entra tenant has been contacted. */
import crypto from "node:crypto";
import { identityFromClaims, authenticationFromClaims } from "./oidc.mjs";

const TENANT_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{2,63}$/;
const sha = (s) => crypto.createHash("sha256").update(s).digest("hex");
const no = (reason) => ({ ok: false, reason });

export function createLoginService({ store, bindings, persons, sessions, oidcFor, autoProvisionEmployees = false, pendingTtlMs = 10 * 60_000, now = () => Date.now(), audit = () => {} } = {}) {
  if (!store || !bindings || !persons || !sessions || typeof oidcFor !== "function") throw new Error("store, bindings, persons, sessions and oidcFor required");
  const pk = (state) => "lgn/" + sha(state);
  const ev = (type, d) => { try { audit({ type, ts: now(), ...d }); } catch { /* the sink never changes a decision */ } };

  async function start({ companyId } = {}) {
    // one answer for "no such company", "not bound" and "inactive": the page must not reveal which companies exist
    const tid = TENANT_RE.test(companyId || "") ? await bindings.entraTenantOf(companyId) : null;
    if (!tid) { ev("login_refused", { reason: "company_unavailable" }); return no("company_unavailable"); }
    const client = oidcFor(tid); if (!client) return no("company_unavailable");
    const b = await client.begin(); if (!b.ok) return no("idp_unavailable");
    if (!(await store.putIfNew(pk(b.pending.state), { companyId, entraTid: tid, nonce: b.pending.nonce, codeVerifier: b.pending.codeVerifier, createdAt: b.pending.createdAt, used: false }))) return no("idp_unavailable");
    return { ok: true, url: b.url };
  }

  async function takePending(state) {
    if (typeof state !== "string" || state.length < 20 || state.length > 200) return null;
    const e = await store.get(pk(state)); if (!e || e.value.used) return null;
    return (await store.putIfMatch(pk(state), { ...e.value, used: true, usedAt: now() }, e.etag)) ? e.value : null; // exactly one caller wins
  }

  async function finish({ params } = {}) {
    const p = await takePending(params && params.state); if (!p) { ev("login_refused", { reason: "no_pending_login" }); return no("no_pending_login"); }
    if (now() - p.createdAt > pendingTtlMs) { ev("login_refused", { reason: "pending_expired", tenantId: p.companyId }); return no("pending_expired"); }
    const client = oidcFor(p.entraTid); if (!client) return no("idp_unavailable");
    const r = await client.complete({ state: params.state, nonce: p.nonce, codeVerifier: p.codeVerifier, createdAt: p.createdAt }, params);
    if (!r.ok) { ev("login_refused", { reason: r.reason, tenantId: p.companyId }); return no("login_failed"); }
    const id = identityFromClaims(r.claims);
    if (!id.ok) { ev("login_refused", { reason: id.reason, tenantId: p.companyId }); return no("login_failed"); }
    // the token must come from the directory this company is bound to, and the binding must still hold
    if (id.entraTenantId !== p.entraTid || (await bindings.resolveEntraTenant(id.entraTenantId)) !== p.companyId) { ev("login_refused", { reason: "tenant_mismatch", tenantId: p.companyId }); return no("login_failed"); }
    let personId;
    if (autoProvisionEmployees) { const e = await persons.ensurePerson({ tenantId: p.companyId, entraObjectId: id.entraObjectId, role: "employee", actor: "login" }); if (!e.ok) { ev("login_refused", { reason: e.reason, tenantId: p.companyId }); return no("login_failed"); } personId = e.personId; }
    else { const f = await persons.findByEntra(p.companyId, id.entraObjectId); if (!f) { ev("login_refused", { reason: "not_provisioned", tenantId: p.companyId }); return no("not_provisioned"); } personId = f.personId; }
    const person = await persons.getActive(personId, p.companyId); if (!person) { ev("login_refused", { reason: "person_not_active", tenantId: p.companyId }); return no("login_failed"); }
    const a = authenticationFromClaims(r.claims);
    const s = sessions.issue({ tenantId: p.companyId, personId, mfa: a.mfa, authTime: a.authTime }); if (!s) return no("login_failed");
    ev("login_succeeded", { tenantId: p.companyId, personId, mfa: a.mfa });
    return { ok: true, cookie: s.cookie, expiresAt: s.expiresAt, tenantId: p.companyId, personId };
  }
  return Object.freeze({ start, finish });
}
