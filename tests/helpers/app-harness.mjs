import fs from "node:fs"; import os from "node:os"; import path from "node:path"; import crypto from "node:crypto";
import { buildApp, bootstrapOwner, openStores } from "../../lib/platform/app.mjs";
import { totpAt, stepOf } from "../../lib/platform/totp.mjs";
import { injected } from "../../tools/start.mjs";
import assert from "node:assert/strict";
/* shared by p5: a real server on loopback + a tiny cookie-jar client (same code as p4) */
const ENV = () => ({ VD_STORE_KEYS: "k1:" + crypto.randomBytes(32).toString("base64"), VD_STORE_KEY_CURRENT: "k1" });

export async function boot(extraEnv = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vdp4-")), env = { ...ENV(), ...extraEnv };
  let clock = Date.now(); const now = () => clock, tick = () => (clock += 31_000);
  const s = openStores({ dataDir: dir, env });
  const owner = await bootstrapOwner({ store: s.store, login: "owner1", now }); await s.file.close();
  assert.equal(owner.ok, true);
  const app = await buildApp({ ...injected, env, dataDir: dir, now }); const a = await app.listen(0), base = "http://127.0.0.1:" + a.port;
  const web = { base, origin: base, tick, skip: (ms) => { clock += ms; }, owner, app, dir, now: () => clock };
  return web;
}
/* a tiny browser: one cookie jar per person */
export function client(w) {
  let cookie = "", csrf = "";
  const c = { async call(method, p, body, { origin = w.origin, noCsrf = false } = {}) {
    const h = { origin }; if (cookie) h.cookie = cookie; if (body !== undefined) h["content-type"] = "application/json"; if (csrf && !noCsrf) h["x-csrf"] = csrf;
    const r = await fetch(w.base + p, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body), redirect: "manual" });
    const sc = r.headers.getSetCookie?.() || []; if (sc.length) cookie = sc[0].split(";")[0];
    const text = await r.text(); let data = null; try { data = JSON.parse(text); } catch { /* not json */ }
    return { status: r.status, data, text, headers: r.headers };
  }, async activate(code, login) {
    const st = await c.call("POST", "/api/auth/activate/start", { code }); assert.equal(st.status, 200, JSON.stringify(st.data));
    w.tick(); const cf = await c.call("POST", "/api/auth/activate/confirm", { code, totp: totpAt(st.data.totpSecret, stepOf(w.now())) }); assert.equal(cf.status, 200, JSON.stringify(cf.data));
    c.secret = st.data.totpSecret; c.key = st.data.accessKey; c.login = login; return c;
  }, code() { w.tick(); return totpAt(c.secret, stepOf(w.now())); },
  async signIn() { const r = await c.call("POST", "/api/auth/login", { login: c.login, accessKey: c.key, totp: c.code() }); assert.equal(r.status, 200, JSON.stringify(r.data)); csrf = r.data.csrf; return r; },
  async stepUp() { const r = await c.call("POST", "/api/auth/step-up", { totp: c.code() }); assert.equal(r.status, 200, JSON.stringify(r.data)); return r; }, get csrf() { return csrf; } };
  return c;
}

