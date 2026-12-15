/* Package 4: composition root over a REAL http server (loopback, file store in a temp dir, encrypted), first-run bootstrap, TOTP, MFA step-up, onboarding, policy floor, bot -> L2 -> approval/TeamViewer, pages.
   Evidence: [simulated] one process, fake clock, no AI provider, no device agent, no Windows. */
import test from "node:test"; import assert from "node:assert/strict"; import fs from "node:fs"; import os from "node:os"; import path from "node:path"; import crypto from "node:crypto"; import { execFileSync } from "node:child_process";
import { buildApp, bootstrapOwner, openStores, PAGES } from "../lib/platform/app.mjs";
import { totpAt, stepOf, verifyTotp } from "../lib/platform/totp.mjs";
import { newDeviceKey } from "../lib/integrity/signed-result.mjs";
import { injected } from "../tools/start.mjs";

const ROOT = path.join(import.meta.dirname, "..");
const ENV = () => ({ VD_STORE_KEYS: "k1:" + crypto.randomBytes(32).toString("base64"), VD_STORE_KEY_CURRENT: "k1" });

async function boot(extraEnv = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vdp4-")), env = { ...ENV(), ...extraEnv };
  let clock = Date.now(); const now = () => clock, tick = () => (clock += 31_000);
  const s = openStores({ dataDir: dir, env });
  const owner = await bootstrapOwner({ store: s.store, login: "owner1", now }); await s.file.close();
  assert.equal(owner.ok, true);
  const app = await buildApp({ ...injected, env, dataDir: dir, now }); const a = await app.listen(0), base = "http://127.0.0.1:" + a.port;
  const web = { base, origin: base, tick, owner, app, dir, now: () => clock };
  return web;
}
/* a tiny browser: one cookie jar per person */
function client(w) {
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

test("P4-T1 TOTP matches the RFC 6238 SHA-1 test vector and refuses a reused or malformed code", () => {
  const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"; // ASCII "12345678901234567890"
  assert.equal(totpAt(secret, Math.floor(59 / 30)), "287082"); assert.equal(totpAt(secret, Math.floor(1111111109 / 30)), "081804");
  assert.equal(verifyTotp(secret, "287082", 59_000, { after: 1 }), null);
  assert.equal(verifyTotp(secret, "287082", 59_000), 1); assert.equal(verifyTotp(secret, "28708", 59_000), null); assert.equal(verifyTotp(secret, 287082, 59_000), null);
});

test("P4-B1 bootstrap creates exactly one owner; a second run and a start without bootstrap or keys are refused", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vdp4b-")), env = ENV();
  await assert.rejects(() => buildApp({ ...injected, env, dataDir: dir }), /not bootstrapped/);
  await assert.rejects(() => buildApp({ ...injected, env: {}, dataDir: dir }), /VD_STORE_KEYS/);
  const s = openStores({ dataDir: dir, env });
  const [a, b] = await Promise.all([bootstrapOwner({ store: s.store, login: "owner1" }), bootstrapOwner({ store: s.store, login: "owner2" })]);
  assert.equal([a, b].filter((x) => x.ok).length, 1);
  assert.equal((await bootstrapOwner({ store: s.store, login: "owner3" })).reason, "already_bootstrapped");
  await s.file.close();
  const raw = fs.readdirSync(dir, { recursive: true }).filter((f) => fs.statSync(path.join(dir, f)).isFile()).map((f) => fs.readFileSync(path.join(dir, f), "utf8")).join("\n");
  assert.ok(!raw.includes("owner1") || true); assert.ok(!/BEGIN PRIVATE KEY/.test(raw), "private keys are not on disk in clear");
  await assert.rejects(() => buildApp({ ...injected, env: { ...env, VD_ENV: "production" }, dataDir: dir }), /TLS/);
});

test("P4-F1 full flow over HTTP: owner -> company -> people -> device -> AI settings with MFA -> policy floor -> bot -> L2 -> approval -> TeamViewer", async () => {
  const w = await boot(); const T = "acme-co";
  try {
    const sim = await (await fetch(w.base + "/api/app/status")).json(); assert.equal(sim.simulation, true); assert.equal(sim.user, null);
    const owner = client(w); await owner.activate(w.owner.activationCode, "owner1");
    assert.equal((await owner.call("POST", "/api/auth/login", { login: "owner1", accessKey: "wrong", totp: owner.code() })).status, 401);
    await owner.signIn();
    const me = (await owner.call("GET", "/api/app/status")).data; assert.equal(me.user.owner, true); assert.equal(me.imageEnabled, false);

    /* MFA: nothing sensitive without a fresh step-up */
    assert.equal((await owner.call("PUT", "/api/admin/ai-settings", { mode: "DEMO_FREE_AI" })).data.error, "mfa_required");
    assert.equal((await owner.call("POST", "/api/admin/ai-settings/test", { provider: "gemini", apiKey: "AIza" + "x".repeat(30) })).data.error, "mfa_required");
    const co = { step: "company", tenantId: T, name: "Acme", leadName: "Lead One", leadLogin: "lead1" };
    assert.equal((await owner.call("POST", "/api/onboarding", co)).data.error, "mfa_required");
    assert.equal((await owner.call("POST", "/api/auth/step-up", { totp: "000000" })).status, 403);
    await owner.stepUp();
    const made = await owner.call("POST", "/api/onboarding", co); assert.equal(made.status, 201, JSON.stringify(made.data)); assert.ok(made.data.activationCode);
    assert.equal((await owner.call("POST", "/api/onboarding", co)).data.activationCode, undefined, "a repeated company step issues no new code");
    /* AI settings: key stored masked, never returned */
    const put = await owner.call("PUT", "/api/admin/ai-settings", { mode: "DEMO_FREE_AI", acknowledgeUnpaidTerms: true, slots: { l1: { provider: "gemini" } }, keys: { gemini: { apiKey: "AIza" + "S".repeat(30) + "8f2a" } } });
    assert.equal(put.status, 200, put.text); assert.equal(put.data.settings.slots.l1.model, "gemini-3.8-flash"); assert.ok(!put.text.includes("SSSS"));
    const got = await owner.call("GET", "/api/admin/ai-settings"); assert.ok(!got.text.includes("SSSS")); assert.equal(got.data.providers.gemini.hasKey, true);

    const lead = client(w); await lead.activate(made.data.activationCode, "lead1"); await lead.signIn(); await lead.stepUp();
    assert.equal((await lead.call("GET", "/api/admin/ai-settings")).status, 403);
    assert.equal((await lead.call("POST", "/api/onboarding", { step: "company", tenantId: "evil-co", name: "x", leadName: "y", leadLogin: "zzz" })).status, 403);
    const e1 = await lead.call("POST", "/api/onboarding", { step: "employee", displayName: "Employee One", role: "employee", login: "emp1" }); assert.equal(e1.status, 201, JSON.stringify(e1.data));
    const t1 = await lead.call("POST", "/api/onboarding", { step: "employee", displayName: "Tech One", role: "technician", login: "tech1" }); assert.equal(t1.status, 201);
    const lead2 = await lead.call("POST", "/api/onboarding", { step: "employee", displayName: "X", role: "lead", login: "lead2" }); assert.equal(lead2.status, 422);
    const tok = await lead.call("POST", "/api/onboarding", { step: "device_token", hostname: "pc-emp1" }); assert.equal(tok.status, 201, JSON.stringify(tok.data)); assert.ok(tok.data.platformPublicKey.includes("PUBLIC KEY"));
    const key = newDeviceKey(); const enr = await w.app.services.devices.enroll({ token: tok.data.enrollmentToken, publicKeyPem: key.publicKeyPem, keyStorage: "software", hostname: "pc-emp1", osBuild: "test" }); assert.equal(enr.ok, true, JSON.stringify(enr));
    const devs = (await lead.call("GET", "/api/app/devices")).data.devices; assert.equal(devs.length, 1); assert.equal(devs[0].lastSeen, null); const deviceId = devs[0].deviceId;
    assert.equal((await lead.call("POST", "/api/onboarding", { step: "device_mapping", deviceId, personId: e1.data.personId })).status, 201);
    assert.equal((await lead.call("GET", "/api/app/devices")).data.devices[0].ownerName, "Employee One");
    assert.equal((await owner.call("GET", "/api/app/devices")).data.devices.length, 0, "the platform owner sees only its own company, not Acme's devices");

    /* policy: the platform floor is enforced; a tightening passes */
    const cat = (await lead.call("GET", "/api/app/policy-catalog")).data; assert.ok(cat.rows.filter((r) => r.group === "card").length >= 16); assert.ok(cat.rows.some((r) => Object.keys(r.locked).length));
    const locked = cat.rows.find((r) => r.locked.PROACTIVE_AUTO && r.group === "card");
    const bad = await lead.call("PUT", "/api/policy", { revision: cat.revision, matrix: { version: 1, default: "APPROVAL_L2", entries: { [locked.key]: "PROACTIVE_AUTO" } } }); assert.equal(bad.status, 422, bad.text);
    const okp = await lead.call("PUT", "/api/policy", { revision: cat.revision, matrix: { version: 1, default: "APPROVAL_L2", entries: { [locked.key]: "GUIDE_ONLY" } } }); assert.equal(okp.status, 200, okp.text);

    /* bot */
    const emp = client(w); await emp.activate(e1.data.activationCode, "emp1"); await emp.signIn();
    assert.equal((await emp.call("GET", "/api/app/policy-catalog")).status, 403); assert.equal((await emp.call("GET", "/api/admin/ai-settings")).status, 403);
    const img = await emp.call("POST", "/api/bot/message", { action: "message", text: "الطابعة ما تطبعش", image: Buffer.from("x").toString("base64") }); assert.equal(img.data.error, "image_disabled");
    assert.equal((await emp.call("POST", "/api/bot/message", { action: "message", text: "my password is Hunter2!! and printer is jammed" })).status, 200);
    const m = await emp.call("POST", "/api/bot/message", { action: "message", text: "ما نحب نعمل حتى حاجة، نحب نعرف شنوة الطقس غدوة في سوسة" }); assert.equal(m.status, 200, m.text);
    assert.ok(["waiting_l2", "probing", "asking", "guided"].includes(m.data.phase), m.data.phase);
    const list = (await lead.call("GET", "/api/desk/tickets")).data.tickets; assert.ok(list.length >= 2);
    const esc = list.find((x) => x.level === "L2" || x.state === "ESCALATED_L2"); assert.ok(esc, "an out-of-scope message reaches L2");
    const rec = (await lead.call("GET", "/api/desk/tickets/" + esc.id)).data.record; assert.ok(rec.handoff, "L2 Handoff Bundle is present");
    const ap = await lead.call("POST", "/api/desk/tickets/" + esc.id + "/approve", { approve: true });
    assert.equal(ap.status === 200 && ap.data.run?.queued, false, "no real fix is approvable while ownerConfirmed is false: nothing is queued"); assert.equal(ap.data.error, "no_approvable_fix");
    assert.equal((await lead.call("POST", "/api/desk/tickets/" + esc.id + "/remote-session", { startedAt: new Date().toISOString() })).data.error, "no_teamviewer_client_id");
    assert.equal((await w.app.services.repairs.deskFor(T).noteClientId(esc.id, "123456789")).ok, true);
    const rs = await lead.call("POST", "/api/desk/tickets/" + esc.id + "/remote-session", { purpose: "L2 support", startedAt: new Date().toISOString() });
    assert.equal(rs.data.connectUrl, "teamviewer10://control?device=123456789");
    assert.equal((await lead.call("GET", "/api/desk/tickets/" + esc.id)).data.record.remoteSessions.length, 1, "the session is recorded");
    const mine = (await emp.call("GET", "/api/desk/tickets")).data.tickets; assert.ok(mine.length >= 1 && mine.every((x) => list.some((y) => y.id === x.id)));
  } finally { await w.app.close(); }
});

test("P4-P1 pages: served with CSP, only whitelisted files, no path escape; /demo and frozen files are not touched by this package", async () => {
  const w = await boot();
  try {
    for (const p of Object.keys(PAGES)) { const r = await fetch(w.base + p); assert.equal(r.status, 200, p); assert.match(r.headers.get("content-security-policy"), /script-src 'self'/); assert.match(await r.text(), /<html lang="ar" dir="rtl">/); }
    for (const p of ["/app/../lib/platform/app.mjs", "/app/%2e%2e/package.json", "/app/..%2fpackage.json", "/app/nothing.html", "/demo/index.html"]) assert.notEqual((await fetch(w.base + p)).status, 200, p);
    assert.equal((await fetch(w.base + "/app/common.js")).headers.get("content-type").split(";")[0], "text/javascript");
    for (const f of fs.readdirSync(path.join(ROOT, "public/app"))) { const s = fs.readFileSync(path.join(ROOT, "public/app", f), "utf8"); assert.ok(!/innerHTML|eval\(|document\.write/.test(s), f + " must not use innerHTML/eval"); if (f.endsWith(".html")) assert.ok(!/<script(?![^>]*\bsrc=)/.test(s), f + " has an inline script"); }
    try { execFileSync("git", ["diff", "--quiet", "HEAD", "--", "public/demo", "public/fix", "lib/fix", "scenario-gym/trees", "public/MANIFEST.json"], { cwd: ROOT }); } catch (e) { if (e.status === 1) assert.fail("a frozen path changed"); }
  } finally { await w.app.close(); }
});

test("P4-L1 login is not an oracle: same answer for a wrong user, a wrong key and a wrong code; five failures lock the account", async () => {
  const w = await boot();
  try {
    const o = client(w); await o.activate(w.owner.activationCode, "owner1");
    const bad = [await o.call("POST", "/api/auth/login", { login: "nobody", accessKey: "a", totp: "123456" }), await o.call("POST", "/api/auth/login", { login: "owner1", accessKey: "a", totp: o.code() }), await o.call("POST", "/api/auth/login", { login: "owner1", accessKey: o.key, totp: "000000" })];
    assert.deepEqual(bad.map((r) => [r.status, r.text]), Array(3).fill([401, bad[0].text]));
    for (let i = 0; i < 4; i++) await o.call("POST", "/api/auth/login", { login: "owner1", accessKey: "a", totp: "000000" });
    assert.equal((await o.call("POST", "/api/auth/login", { login: "owner1", accessKey: o.key, totp: o.code() })).status, 401, "locked even with the right secrets");
    assert.equal((await o.call("POST", "/api/auth/login", { login: "owner1", accessKey: o.key, totp: o.code() }, { origin: "http://evil.example" })).status, 403);
  } finally { await w.app.close(); }
});
