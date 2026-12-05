/* S1: server-validated sessions. A signed cookie value is NOT enough: every request is also checked against server-side revocation (one sid, or everything issued to a person before a
   cut-off), so logout and off-boarding take effect on the NEXT request, not after the cookie expires. Keys are company-prefixed.
   Cookie value = base64url(payload) "." base64url(HMAC-SHA256(secret, payload)). Secrets: `current` signs; `current` and `previous` verify (rotation). Min 32 bytes each.
   CSRF token = HMAC(secret, "csrf" + sid): stateless, never in the cookie, handed to the page by /me, compared in constant time.
   Evidence level: [simulated] memory store. */
import crypto from "node:crypto";

export const SESSION_TTL_MS = 8 * 3600_000;
const TENANT_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{2,63}$/, PERSON_RE = /^pr_[0-9a-f]{32}$/, SID_RE = /^[A-Za-z0-9_-]{43}$/;
const b64u = (b) => Buffer.from(b).toString("base64url");
const eq = (a, b) => { const x = crypto.createHash("sha256").update(String(a)).digest(), y = crypto.createHash("sha256").update(String(b)).digest(); return crypto.timingSafeEqual(x, y); };

export function createSessionService({ store, secrets, now = () => Date.now(), ttlMs = SESSION_TTL_MS } = {}) {
  if (!store) throw new Error("store required");
  const sec = [secrets && secrets.current, secrets && secrets.previous].filter(Boolean).map((s) => (Buffer.isBuffer(s) ? s : Buffer.from(String(s), "utf8")));
  if (!sec.length || sec.some((s) => s.length < 32)) throw new Error("session secret of at least 32 bytes required (fail closed)");
  const mac = (s, text) => crypto.createHmac("sha256", s).update(text).digest();
  const rk = (t, sid) => "sessrev/" + t + "/" + sid, nk = (t, p) => "sessnb/" + t + "/" + p;

  return Object.freeze({
    issue({ tenantId, personId, mfa = false, authTime = null } = {}) {
      if (!TENANT_RE.test(tenantId || "") || !PERSON_RE.test(personId || "")) return null;
      const iat = now(), sid = b64u(crypto.randomBytes(32));
      const payload = b64u(JSON.stringify({ v: 1, t: tenantId, p: personId, sid, iat, exp: iat + ttlMs, mfa: mfa === true, at: Number.isFinite(authTime) ? authTime : null }));
      return { cookie: payload + "." + b64u(mac(sec[0], payload)), sid, expiresAt: iat + ttlMs, csrf: b64u(mac(sec[0], "csrf" + sid)) };
    },
    async verify(cookie) {
      if (typeof cookie !== "string" || cookie.length > 1024) return { ok: false, reason: "no_session" };
      const dot = cookie.indexOf("."); if (dot < 1 || cookie.indexOf(".", dot + 1) !== -1) return { ok: false, reason: "bad_session" };
      const payload = cookie.slice(0, dot), sig = cookie.slice(dot + 1);
      let used = -1; for (let i = 0; i < sec.length; i++) if (eq(b64u(mac(sec[i], payload)), sig)) { used = i; break; }
      if (used < 0) return { ok: false, reason: "bad_session" };
      let s; try { s = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")); } catch { return { ok: false, reason: "bad_session" }; }
      if (!s || s.v !== 1 || !TENANT_RE.test(s.t) || !PERSON_RE.test(s.p) || !SID_RE.test(s.sid) || !Number.isSafeInteger(s.iat) || !Number.isSafeInteger(s.exp)) return { ok: false, reason: "bad_session" };
      const t = now(); if (t >= s.exp || t < s.iat - 60_000) return { ok: false, reason: "expired" };
      if (await store.get(rk(s.t, s.sid))) return { ok: false, reason: "revoked" };
      const nb = await store.get(nk(s.t, s.p)); if (nb && s.iat <= nb.value.before) return { ok: false, reason: "revoked" };
      return { ok: true, session: Object.freeze({ tenantId: s.t, personId: s.p, sid: s.sid, mfa: s.mfa === true, authTime: s.at, issuedAt: s.iat, expiresAt: s.exp, csrf: b64u(mac(sec[0], "csrf" + s.sid)), csrfAccepts: [b64u(mac(sec[used], "csrf" + s.sid))] }) };
    },
    csrfOk(session, token) { return !!session && typeof token === "string" && token.length < 200 && session.csrfAccepts.some((c) => eq(c, token)); },
    async revoke(tenantId, sid) { if (!TENANT_RE.test(tenantId || "") || !SID_RE.test(sid || "")) return false; await store.putIfNew(rk(tenantId, sid), { at: now() }); return true; },
    /* every session issued to this person up to now stops working (off-boarding, role change, suspected theft) */
    async revokeAllFor(tenantId, personId) {
      if (!TENANT_RE.test(tenantId || "") || !PERSON_RE.test(personId || "")) return false;
      for (let i = 0; i < 10; i++) { const t = now(), e = await store.get(nk(tenantId, personId)); if (e ? await store.putIfMatch(nk(tenantId, personId), { before: Math.max(t, e.value.before) }, e.etag) : await store.putIfNew(nk(tenantId, personId), { before: t })) return true; }
      return false;
    },
  });
}
