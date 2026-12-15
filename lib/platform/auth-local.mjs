/* /api/auth/*: activation, sign-in, sign-out and step-up for the local accounts (accounts.mjs). Every write needs the configured Origin; sign-out and step-up also need the session's CSRF token.
   The session cookie is the same one the rest of the platform verifies (lib/identity/session.mjs). */
import { json, parseBody, routeOf } from "./http-util.mjs";
import { COOKIE } from "./auth-http.mjs";

const cookie = (v, maxAge) => `${COOKIE}=${v}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
export const cookieValue = (headers = {}) => { const m = new RegExp("(?:^|;\\s*)" + COOKIE + "=([^;]+)").exec(headers.cookie || ""); return m ? m[1] : null; };
export function createLocalAuthApi({ accounts, sessions, limiter, origins } = {}) {
  if (!accounts || !sessions || !limiter || !origins?.length) throw new Error("accounts, sessions, limiter and origins required");
  const withCookie = (r, c) => ({ ...r, headers: { ...r.headers, "set-cookie": c } });
  return async function handle(req = {}) {
    const route = routeOf(req.path).replace(/^\/api\/auth\//, "");
    if (!["login", "logout", "step-up", "activate/start", "activate/confirm"].includes(route)) return json(404, { error: "not_found" });
    if (req.method !== "POST") return json(405, { error: "method_not_allowed" });
    if (!origins.includes(req.headers?.origin)) return json(403, { error: "bad_origin" });
    const b = parseBody(req.body); if (!b) return json(400, { error: "bad_request" });
    try {
      if (route === "logout" || route === "step-up") {
        const v = await sessions.verify(cookieValue(req.headers)); if (!v.ok || !sessions.csrfOk(v.session, req.headers["x-csrf"])) return json(401, { error: "unauthorized" });
        if (route === "logout") { await sessions.revoke(v.session.tenantId, v.session.sid); return withCookie(json(200, { ok: true }), cookie("", 0)); }
        const r = await accounts.stepUp({ personId: v.session.personId, sid: v.session.sid, totp: b.totp }); return json(r.ok ? 200 : 403, r);
      }
      const l = await limiter.hit("auth", String(req.ip || "unknown"), { max: 30, windowMs: 10 * 60_000 }); if (!l.ok) return json(429, { error: "rate_limited" });
      if (route === "activate/start") { const r = await accounts.activateStart(b.code); return json(r.ok ? 200 : 403, r); }
      if (route === "activate/confirm") { const r = await accounts.activateConfirm(b.code, b.totp); return json(r.ok ? 200 : 403, r); }
      const r = await accounts.login(b); if (!r.ok) return json(401, { error: "invalid_credentials" });
      const s = sessions.issue({ tenantId: r.tenantId, personId: r.personId, mfa: true, authTime: Date.now() });
      return withCookie(json(200, { ok: true, csrf: s.csrf }), cookie(s.cookie, Math.max(1, Math.floor((s.expiresAt - Date.now()) / 1000))));
    } catch { return json(500, { error: "internal_error" }); }
  };
}
