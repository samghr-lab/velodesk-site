/* Server composition: mounts the three pure HTTP surfaces on ONE http-server with real company/employee authentication.
     /api/business/*  auth-http   (OIDC login, session cookie __Host-vd_b, /me, logout)       -- lib/identity/oidc untouched
     /api/device/*    device-http (enroll, claim, result, update): device-signature auth, no session
     /api/desk/*      desk-http   (L1/L2 tickets, /run bridge): session cookie + CSRF + same-Origin on every write
   Everything is INJECTED (stores, persons, sessions, login service, device auth, orders, bridge, desk factory): this file holds no secrets, no keys and no network code, so production keys / OIDC
   configuration stay owner-owned. The orders / desk / bridge to inject are built by compose-repairs.mjs, which always wires the AUTO_L1 gate. The role of the SESSION decides the desk actor: employee -> employee, technician -> l2_engineer, lead -> it_approver. A request body never names an actor. */
import { createHttpServer } from "./http-server.mjs";
import { createDeskApi } from "./desk-http.mjs";
import { createAdminApi } from "./ai-settings.mjs";
import { createPolicyApi } from "./policy-service.mjs";
import { createBotApi, BOT_LIMITS } from "./bot-service.mjs";
import { createOnboardingApi } from "./onboarding.mjs";
import { COOKIE } from "./auth-http.mjs";
const ACTOR_OF = Object.freeze({ employee: "employee", technician: "l2_engineer", lead: "it_approver" });
const cookieOf = (h) => { const m = new RegExp("(?:^|;\\s*)" + COOKIE + "=([^;]+)").exec(h.cookie || ""); return m ? m[1] : null; };
/* HOST / PORT from the environment; default loopback:8787. A non-loopback HOST is refused later by createHttpServer unless TLS options are given. */
export function serverConfigFromEnv(env = process.env) {
  const host = (env.HOST || "127.0.0.1").trim(), port = env.PORT === undefined || env.PORT === "" ? 8787 : Number(env.PORT);
  if (!/^[A-Za-z0-9.:_-]{1,253}$/.test(host)) throw new Error("refused: invalid HOST");
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error("refused: invalid PORT");
  return { host, port };
}
export function sessionAuthorizer({ sessions, persons, origin }) {
  if (!sessions || !persons || typeof origin !== "string" || !/^https?:\/\/[^/]+$/.test(origin)) throw new Error("sessions, persons and an origin are required");
  return async (req) => {
    const h = Object.fromEntries(Object.entries(req.headers || {}).map(([k, v]) => [k.toLowerCase(), String(v)]));
    const v = await sessions.verify(cookieOf(h)); if (!v.ok) return { ok: false };
    const s = v.session, p = await persons.getActive(s.personId, s.tenantId); if (!p || !ACTOR_OF[p.role]) return { ok: false };
    if (req.method && !["GET", "HEAD"].includes(req.method)) { if (h.origin !== origin || !sessions.csrfOk(s, h["x-csrf"])) return { ok: false }; }   // writes: same Origin + the session's CSRF token
    return { ok: true, tenantId: s.tenantId, actor: ACTOR_OF[p.role], personId: s.personId, sid: s.sid };
  };
}
export function composeServer({ authApi, deviceApi, deskFor, bridge = null, approvals = null, bot = null, aiSettings = null, policy = null, onboarding = null, ownerPersonIds = [], stepUp, sessions, persons, origin, host = "127.0.0.1", tls = null, maxBody } = {}) {
  if (typeof authApi !== "function" || typeof deviceApi !== "function" || typeof deskFor !== "function") throw new Error("authApi, deviceApi and deskFor are required");
  const authorize = sessionAuthorizer({ sessions, persons, origin });
  const routes = [{ prefix: "/api/business", handler: authApi }, { prefix: "/api/device", handler: deviceApi }, { prefix: "/api/desk", handler: createDeskApi({ deskFor, authorize, bridge, approvals }) }];
  if (bot) routes.push({ prefix: "/api/bot", handler: createBotApi({ bot, authorize }), maxBody: BOT_LIMITS.bodyBytes });
  if (aiSettings) routes.push({ prefix: "/api/admin", handler: createAdminApi({ settings: aiSettings, authorize, ownerPersonIds, ...(stepUp ? { stepUp } : {}) }) });
  if (policy) routes.push({ prefix: "/api/policy", handler: createPolicyApi({ policy, authorize }) });
  if (onboarding) routes.push({ prefix: "/api/onboarding", handler: createOnboardingApi({ ...onboarding, authorize, ownerPersonIds }) });
  return createHttpServer({ host, tls, ...(maxBody ? { maxBody } : {}), routes });
}
