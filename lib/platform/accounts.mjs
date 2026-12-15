/* Local sign-in WITHOUT passwords (owner order P4; earlier decision "no password for anybody" is kept). Every account has two generated secrets:
     access key   128 random bits, shown once at activation, only its SHA-256 is stored (kept in the user's password manager)
     TOTP         in an authenticator app (lib/platform/totp.mjs)
   An account starts as an invitation: a one-time activation code (72 h) given to the person by the owner or their lead.
   Step-up: actions marked sensitive need a FRESH code; the confirmation is recorded per session for 5 minutes. A used time step is never accepted again.
   The store given here must be the ENCRYPTED one: it holds TOTP secrets.
   What this is not: a replacement for the company's OIDC/Entra sign-in with phishing-resistant MFA; the two secrets can both be phished. */
import crypto from "node:crypto";
import { base32, verifyTotp } from "./totp.mjs";

export const INVITE_TTL_MS = 72 * 3600_000, STEPUP_TTL_MS = 5 * 60_000, LOCK = Object.freeze({ failures: 5, ms: 15 * 60_000 });
export const LOGIN_RE = /^[a-z0-9._@+-]{3,80}$/;
const h = (s) => crypto.createHash("sha256").update(String(s)).digest("hex");
const rnd = (n) => crypto.randomBytes(n).toString("base64url");
const same = (a, b) => crypto.timingSafeEqual(Buffer.from(h(a)), Buffer.from(h(b)));

export function createAccounts({ store, persons, now = () => Date.now(), audit = () => {}, issuer = "VeloDesk" } = {}) {
  if (!store || !persons) throw new Error("store and persons required");
  const ak = (login) => "acct/" + h(login), ck = (code) => "acctcode/" + h(code), pk = (pid) => "acctperson/" + pid;
  const ev = (type, d) => { try { audit({ type, ts: now(), ...d }); } catch { /* never changes a decision */ } };
  const no = (reason) => ({ ok: false, reason });
  async function cas(key, fn) { for (let i = 0; i < 10; i++) { const e = await store.get(key); if (!e) return null; const v = fn(structuredClone(e.value)); if (!v) return null; if (await store.putIfMatch(key, v, e.etag)) return v; } return null; }
  async function set(key, value) { for (let i = 0; i < 10; i++) { const e = await store.get(key); if (e ? await store.putIfMatch(key, value, e.etag) : await store.putIfNew(key, value)) return true; } return false; }
  async function pending(code) { if (typeof code !== "string" || code.length > 100) return null; const c = await store.get(ck(code)); if (!c) return null; const a = await store.get(c.value.account); return a && a.value.codeHash === h(code) && now() < a.value.codeExpires ? { key: c.value.account, rec: a.value } : null; }

  return {
    /* creates or RESETS the sign-in of a person; the old secrets stop working at once. The caller has already decided who may do this. */
    async invite({ tenantId, personId, login, actor }) {
      const name = String(login || "").trim().toLowerCase(); if (!LOGIN_RE.test(name)) return no("bad_login");
      if (!(await persons.getActive(personId, tenantId))) return no("not_found");
      const key = ak(name), cur = await store.get(key); if (cur && cur.value.personId !== personId) return no("login_taken");
      const old = await store.get(pk(personId)); if (old && old.value.account !== key) await cas(old.value.account, (a) => ({ ...a, state: "removed", keyHash: null, secret: null, codeHash: null }));
      const code = rnd(18);
      await set(key, { login: name, tenantId, personId, state: "invited", codeHash: h(code), codeExpires: now() + INVITE_TTL_MS, secret: null, keyHash: null, lastStep: -1, failures: 0, lockedUntil: 0 });
      await set(ck(code), { account: key }); await set(pk(personId), { account: key });
      ev("account_invited", { tenantId, personId, actor }); return { ok: true, activationCode: code, login: name, expiresAt: new Date(now() + INVITE_TTL_MS).toISOString() };
    },
    async activateStart(code) {
      const p = await pending(code); if (!p) return no("invalid_code");
      const secret = base32(crypto.randomBytes(20)), accessKey = rnd(16);
      if (!(await cas(p.key, (a) => ({ ...a, secret, keyHash: h(accessKey) })))) return no("conflict");
      return { ok: true, login: p.rec.login, accessKey, totpSecret: secret, otpauth: `otpauth://totp/${encodeURIComponent(issuer + ":" + p.rec.login)}?secret=${secret}&issuer=${encodeURIComponent(issuer)}` };
    },
    async activateConfirm(code, totp) {
      const p = await pending(code); if (!p || !p.rec.secret) return no("invalid_code");
      if (p.rec.failures >= LOCK.failures && now() < p.rec.lockedUntil) return no("locked");
      const step = verifyTotp(p.rec.secret, totp, now(), { after: p.rec.lastStep });
      if (step === null) { await cas(p.key, (a) => ({ ...a, failures: a.failures + 1, lockedUntil: now() + LOCK.ms })); return no("invalid_totp"); }
      if (!(await cas(p.key, (a) => (a.codeHash === h(code) ? { ...a, state: "active", codeHash: null, lastStep: step, failures: 0 } : null)))) return no("conflict");
      ev("account_activated", { tenantId: p.rec.tenantId, personId: p.rec.personId }); return { ok: true };
    },
    /* one answer for every failure */
    async login({ login, accessKey, totp } = {}) {
      const name = String(login || "").trim().toLowerCase(); if (!LOGIN_RE.test(name)) return no("invalid");
      const key = ak(name), e = await store.get(key); if (!e || e.value.state !== "active") return no("invalid");
      const a = e.value; if (a.failures >= LOCK.failures && now() < a.lockedUntil) return no("invalid");
      const step = typeof accessKey === "string" && same(h(accessKey), a.keyHash) ? verifyTotp(a.secret, totp, now(), { after: a.lastStep }) : null;
      if (step === null || !(await persons.getActive(a.personId, a.tenantId))) {
        await cas(key, (x) => ({ ...x, failures: (now() >= x.lockedUntil && x.failures >= LOCK.failures ? 0 : x.failures) + 1, lockedUntil: now() + LOCK.ms }));
        ev("login_failed", { tenantId: a.tenantId, personId: a.personId }); return no("invalid");
      }
      if (!(await cas(key, (x) => (x.lastStep < step ? { ...x, lastStep: step, failures: 0, lockedUntil: 0 } : null)))) return no("invalid");
      ev("login_ok", { tenantId: a.tenantId, personId: a.personId }); return { ok: true, tenantId: a.tenantId, personId: a.personId };
    },
    async stepUp({ personId, sid, totp }) {
      const p = await store.get(pk(personId)); if (!p || !sid) return no("invalid");
      const e = await store.get(p.value.account); if (!e || e.value.state !== "active" || e.value.personId !== personId) return no("invalid");
      const a = e.value; if (a.failures >= LOCK.failures && now() < a.lockedUntil) return no("locked");
      const step = verifyTotp(a.secret, totp, now(), { after: a.lastStep });
      if (step === null || !(await cas(p.value.account, (x) => (x.lastStep < step ? { ...x, lastStep: step, failures: 0 } : null)))) { await cas(p.value.account, (x) => ({ ...x, failures: x.failures + 1, lockedUntil: now() + LOCK.ms })); return no("invalid_totp"); }
      await set("stepup/" + h(sid), { personId, until: now() + STEPUP_TTL_MS }); ev("step_up_ok", { tenantId: a.tenantId, personId });
      return { ok: true, until: new Date(now() + STEPUP_TTL_MS).toISOString() };
    },
    async steppedUp({ personId, sid }) { if (!sid) return false; const e = await store.get("stepup/" + h(sid)); return !!e && e.value.personId === personId && now() < e.value.until; },
    async loginOf(personId) { const p = await store.get(pk(personId)); if (!p) return null; const a = await store.get(p.value.account); return a && a.value.personId === personId ? { login: a.value.login, state: a.value.state } : null; },
  };
}
