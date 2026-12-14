/* S5: the HTTP surface the Device Agent talks to. Pure handler ({method,path,headers,body(string),ip} -> {status,headers,body}); the Netlify wrapper comes in S8.
   /api/device/enroll        token-based, unauthenticated by nature, limited per client
   /api/device/claim         authenticated (device signature): hands out ONE signed execution request or nothing
   /api/device/result        authenticated: the signed result; the server verifies again and decides close/escalate itself
   /api/device/update/check  /api/device/update/download   authenticated
   /api/device/probe/claim  /api/device/probe/result  /api/device/watch/report   authenticated (P3b): fixed read-only probe ids in, facts out
   Every authentication failure is the same 401. The device never learns the platform's verdict beyond ok/status. */
import { clientKey } from "./ratelimit.mjs";
const HEADERS = { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", "x-content-type-options": "nosniff", "referrer-policy": "no-referrer", "strict-transport-security": "max-age=63072000; includeSubDomains" };
const json = (status, body, extra = {}) => ({ status, headers: { ...HEADERS, ...extra }, body: JSON.stringify(body) });
export function createDeviceApi({ auth, orders, devices, limiter, updates = null, probes = null, onSettled = null, audit = () => {}, now = () => Date.now() } = {}) {
  if (!auth || !orders || !devices || !limiter) throw new Error("auth, orders, devices and limiter required");
  return async function handle({ method = "POST", path = "", headers = {}, body = "", ip = "" } = {}) {
    const h = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), String(v)])), route = String(path).replace(/\/+$/, "");
    try {
      if (method !== "POST") return json(405, { error: "method_not_allowed" }, { allow: "POST" });
      if (!/^application\/json\b/i.test(h["content-type"] || "")) return json(415, { error: "json_required" });
      if (route === "/api/device/enroll") {
        const l = await limiter.hit("dev-enroll", clientKey(ip, h), { max: 10, windowMs: 60_000 }); if (!l.ok) return json(429, { error: "rate_limited" });
        let b; try { b = JSON.parse(body); } catch { return json(400, { error: "bad_request" }); } if (!b || typeof b !== "object") return json(400, { error: "bad_request" });
        const r = await devices.enroll({ token: b.token, publicKeyPem: b.publicKeyPem, keyStorage: b.keyStorage, hostname: b.hostname, osBuild: b.osBuild });
        return r && r.ok ? json(200, { state: r.state, deviceId: r.deviceId, fingerprint: r.fingerprint || null }) : json(403, { error: "enrolment_refused" });
      }
      if (!["/api/device/claim", "/api/device/result", "/api/device/update/check", "/api/device/update/download", ...(probes ? ["/api/device/probe/claim", "/api/device/probe/result", "/api/device/watch/report"] : [])].includes(route)) return json(404, { error: "not_found" });
      const a = await auth.verify({ method: "POST", path: route, headers: h, body }); if (!a.ok) return a.reason === "unavailable" ? json(503, { error: "unavailable" }) : a.reason === "bad_request" ? json(400, { error: "bad_request" }) : json(401, { error: "unauthenticated" });
      const dl = await limiter.hit("dev-req", a.device.deviceId, { max: 60, windowMs: 60_000 }); if (!dl.ok) return json(429, { error: "rate_limited" }, { "retry-after": String(Math.ceil(dl.retryAfterMs / 1000)) });
      let b; try { b = JSON.parse(body); } catch { return json(400, { error: "bad_request" }); } if (!b || typeof b !== "object" || Array.isArray(b)) return json(400, { error: "bad_request" });
      if (route === "/api/device/claim") { const r = await orders.claim({ device: a.device }); return r.ok ? json(200, { order: r.order || null }) : json(503, { error: "unavailable" }); }
      if (route === "/api/device/result") {
        const r = await orders.submitResult({ device: a.device, raw: b }); if (!r.ok) return r.reason === "unavailable" ? json(503, { error: "unavailable" }) : json(409, { error: "result_refused" });
        if (onSettled) { try { await onSettled(r); } catch { try { audit({ type: "on_settled_failed", ts: now(), tenantId: a.device.tenantId, runId: r.runId }); } catch { /* ignore */ } } }
        return json(200, { ok: true, status: r.status });
      }
      if (probes && route === "/api/device/probe/claim") { const r = await probes.claim({ device: a.device }); return r.ok ? json(200, { request: r.request }) : json(503, { error: "unavailable" }); }
      if (probes && route === "/api/device/probe/result") { const r = await probes.submit({ device: a.device, requestId: b.requestId, facts: b.facts }); return r.ok ? json(200, { ok: true }) : json(r.reason === "bad_request" ? 400 : 409, { error: "result_refused" }); }
      if (probes && route === "/api/device/watch/report") { const r = await probes.watchReport({ device: a.device, findings: b.findings }); return r.ok ? json(200, { ok: true, stored: r.stored }) : json(400, { error: "bad_request" }); }
      if (!updates) return json(404, { error: "not_found" });
      if (route === "/api/device/update/check") { const r = await updates.check({ currentVersion: b.currentVersion }); return json(200, { release: r.release }); }
      const d = await updates.download({ version: b.version }); return d.ok ? json(200, { contentBase64: d.contentBase64 }) : json(404, { error: "not_found" });
    } catch { return json(503, { error: "unavailable" }); }
  };
}
