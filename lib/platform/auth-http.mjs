/* S1: the HTTP surface of identity: /auth/login, /auth/callback, /auth/logout, /me. A pure handler: ({method,path,headers,query,body,ip}) -> {status,headers,body}; the Netlify wrapper comes later.
   Rules: session cookie `__Host-vd_b` (HttpOnly, Secure, SameSite=Lax, Path=/); state-changing requests need JSON + same Origin + the CSRF token from /me; errors are generic;
   security headers on everything; per-client limits (clientKey) on the unauthenticated routes. Company context for every later route comes from the SESSION, never from the request. */
import { clientKey } from "./ratelimit.mjs";

export const COOKIE = "__Host-vd_b";
const HEADERS = { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", "x-content-type-options": "nosniff", "referrer-policy": "no-referrer", "strict-transport-security": "max-age=63072000; includeSubDomains", "x-frame-options": "DENY", "content-security-policy": "default-src 'none'; frame-ancestors 'none'" };
const json = (status, body, extra = {}) => ({ status, headers: { ...HEADERS, ...extra }, body: JSON.stringify(body) });
const GENERIC = { login_failed: [401, "login_failed"], no_pending_login: [401, "login_failed"], pending_expired: [401, "login_failed"], not_provisioned: [403, "not_provisioned"], company_unavailable: [404, "company_unavailable"], idp_unavailable: [503, "idp_unavailable"] };
const cookieOf = (h) => { const m = /(?:^|;\s*)__Host-vd_b=([^;]+)/.exec(h.cookie || ""); return m ? m[1] : null; };
const setCookie = (v, maxAgeS) => `${COOKIE}=${v}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAgeS}`;

export function createAuthApi({ login, sessions, persons, limiter, origin, landing = "/support/", now = () => Date.now() } = {}) {
  if (!login || !sessions || !persons || !limiter || typeof origin !== "string" || !/^https:\/\/[^/]+$/.test(origin)) throw new Error("login, sessions, persons, limiter and an https origin required");
  return async function handle(req = {}) {
    const { method = "GET", path = "", headers = {}, query = {}, ip = "" } = req;
    const h = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), String(v)]));
    const route = String(path).replace(/^\/api\/business/, "").replace(/\/+$/, "") || "/";
    try {
      const lim = await limiter.hit("auth-ip", clientKey(ip, h), { max: 60, windowMs: 60_000 }); if (!lim.ok) return json(429, { error: "rate_limited" }, { "retry-after": String(Math.ceil(lim.retryAfterMs / 1000)) });

      if (route === "/auth/login" && method === "GET") {
        const r = await login.start({ companyId: query.c }); if (!r.ok) { const [s, e] = GENERIC[r.reason] || [400, "bad_request"]; return json(s, { error: e }); }
        return { status: 302, headers: { ...HEADERS, location: r.url }, body: "" };
      }
      if (route === "/auth/callback" && method === "GET") {
        const r = await login.finish({ params: { state: query.state, code: query.code, error: query.error } });
        if (!r.ok) { const [s, e] = GENERIC[r.reason] || [401, "login_failed"]; return json(s, { error: e }); }
        return { status: 302, headers: { ...HEADERS, location: landing, "set-cookie": setCookie(r.cookie, Math.max(1, Math.floor((r.expiresAt - now()) / 1000))) }, body: "" };
      }
      // ---- authenticated routes
      const v = await sessions.verify(cookieOf(h)); if (!v.ok) return json(401, { error: "unauthenticated" });
      const s = v.session, p = await persons.getActive(s.personId, s.tenantId); if (!p) return json(401, { error: "unauthenticated" }); // a disabled person loses the session on the next request
      const sl = await limiter.hit("auth-subject", s.tenantId + ":" + s.personId, { max: 120, windowMs: 60_000 }); if (!sl.ok) return json(429, { error: "rate_limited" });
      if (route === "/me" && method === "GET") return json(200, { personId: s.personId, tenantId: s.tenantId, role: p.role, mfa: s.mfa, authTime: s.authTime, expiresAt: s.expiresAt, csrf: s.csrf });
      if (route === "/auth/logout" && method === "POST") {
        if (h.origin !== origin) return json(403, { error: "bad_origin" });
        if (!/^application\/json\b/i.test(h["content-type"] || "")) return json(415, { error: "json_required" });
        if (!sessions.csrfOk(s, h["x-csrf"])) return json(403, { error: "bad_csrf" });
        await sessions.revoke(s.tenantId, s.sid);
        return json(200, { ok: true }, { "set-cookie": setCookie("", 0) });
      }
      return json(404, { error: "not_found" });
    } catch { return json(500, { error: "server_error" }); } // no detail, no stack
  };
}
