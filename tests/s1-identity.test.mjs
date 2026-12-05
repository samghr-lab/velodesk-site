/* S1: identity, session and tenant context through the FULL HTTP handler. Evidence: [simulated] — an in-process identity provider (real RSA/RS256), memory store, fake clock.
   Nothing here proves how a real Entra tenant, Netlify Blobs or a browser behaves. */
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createMemoryStore } from "../lib/store/cas-store.mjs";
import { createPersonRegistry } from "../lib/authority/persons.mjs";
import { createCompanyRegistry, COMPANY_SCHEMA } from "../lib/authority/companies.mjs";
import { createAuditChain } from "../lib/authority/audit-chain.mjs";
import { generateSigningKey, signBytes, canonicalJson, keyFingerprint } from "../lib/integrity/manifest.mjs";
import { createOidcClient } from "../lib/identity/oidc.mjs";
import { createTenantBindingRegistry, BINDING_SCHEMA } from "../lib/identity/tenant-binding.mjs";
import { createSessionService } from "../lib/identity/session.mjs";
import { createLoginService } from "../lib/identity/login-service.mjs";
import { createLimiter, clientKey } from "../lib/platform/ratelimit.mjs";
import { createAuthApi, COOKIE } from "../lib/platform/auth-http.mjs";

const H = 3600_000, ORIGIN = "https://app.example.test", CLIENT = "client-abc", REDIR = ORIGIN + "/api/business/auth/callback";
const guid = () => crypto.randomUUID(), b64u = (x) => Buffer.from(x).toString("base64url");
const OWNER = generateSigningKey();
const rsa = () => { const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 }); return { privateKey, jwk: { ...publicKey.export({ format: "jwk" }), kid: "k1", use: "sig", alg: "RS256" } }; };
const IDPKEY = rsa();
const sign = (claims) => { const h = b64u(JSON.stringify({ alg: "RS256", typ: "JWT", kid: "k1" })), p = b64u(JSON.stringify(claims)); return h + "." + p + "." + crypto.sign("sha256", Buffer.from(h + "." + p), IDPKEY.privateKey).toString("base64url"); };

function world({ autoProvision = false, secret = crypto.randomBytes(32), auditOk = true } = {}) {
  const clock = { t: 1_800_000_000_000 }, now = () => clock.t, store = createMemoryStore(), chain = createAuditChain({ store, now });
  const events = []; const sink = (e) => { events.push(e); chain.sink(e); };
  const boot = createPersonRegistry({ store, now, audit: sink });
  const companies = createCompanyRegistry({ store, persons: boot, ownerPublicKeyPem: OWNER.publicKeyPem, now, audit: sink, auditStrict: (e) => chain.append(e) });
  const persons = createPersonRegistry({ store, now, audit: sink, companies });
  const bindings = createTenantBindingRegistry({ store, companies, ownerPublicKeyPem: OWNER.publicKeyPem, now, auditStrict: async (e) => { if (!auditOk) throw new Error("down"); return chain.append(e); } });
  const idp = { codes: new Map(), override: {}, amr: ["pwd", "mfa"], authTime: null };
  const issuerOf = (tid) => `https://login.example.test/${tid}/v2.0`;
  const getJson = async (url) => { if (url.endsWith("/.well-known/openid-configuration")) return { issuer: url.replace("/.well-known/openid-configuration", ""), authorization_endpoint: "https://login.example.test/authorize", token_endpoint: "https://login.example.test/token", jwks_uri: "https://login.example.test/keys" }; if (url === "https://login.example.test/keys") return { keys: [IDPKEY.jwk] }; throw new Error("unexpected " + url); };
  const postForm = async (url, f) => { const rec = idp.codes.get(f.code); if (!rec) return { error: "invalid_grant" }; idp.codes.delete(f.code);
    if (crypto.createHash("sha256").update(f.code_verifier || "").digest("base64url") !== rec.challenge) return { error: "invalid_grant" };
    const n = Math.floor(clock.t / 1000);
    return { id_token: sign({ iss: issuerOf(rec.tid), aud: CLIENT, sub: "sub-" + rec.oid, oid: rec.oid, tid: rec.tid, iat: n, exp: n + 3600, nonce: rec.nonce, amr: idp.amr, ...(idp.authTime ? { auth_time: idp.authTime } : {}), ...idp.override }) }; };
  const oidcFor = (tid) => createOidcClient({ issuer: issuerOf(tid), clientId: CLIENT, redirectUri: REDIR, getJson, postForm, now });
  const sessions = createSessionService({ store, secrets: { current: secret }, now });
  const login = createLoginService({ store, bindings, persons, sessions, oidcFor, autoProvisionEmployees: autoProvision, now, audit: sink });
  const limiter = createLimiter({ store, now });
  const api = createAuthApi({ login, sessions, persons, limiter, origin: ORIGIN, now });
  const rec = (o) => ({ schema: COMPANY_SCHEMA, tenantId: "acme-corp", name: "Acme", issuedAt: clock.t - 1000, notAfter: clock.t + 24 * H, ownerFingerprint: keyFingerprint(OWNER.publicKeyPem), firstLead: { entraObjectId: guid() }, ...o });
  const mkCompany = async (o = {}) => { const r = rec(o); const c = await companies.create(r, signBytes(canonicalJson(r), OWNER.privateKeyPem)); assert.equal(c.ok, true, JSON.stringify(c)); return { r, c }; };
  const brec = (o) => ({ schema: BINDING_SCHEMA, tenantId: "acme-corp", entraTenantId: guid(), issuedAt: clock.t - 1000, notAfter: clock.t + 24 * H, ownerFingerprint: keyFingerprint(OWNER.publicKeyPem), ...o });
  const bindCompany = async (o = {}, key = OWNER) => { const r = brec(o); return { r, res: await bindings.bind(r, signBytes(canonicalJson(r), key.privateKeyPem)) }; };
  const call = (req) => api({ method: "GET", headers: {}, query: {}, ip: "203.0.113.5", ...req });
  /* a complete browser-like login for (company, oid, tid): returns the final callback response */
  const browserLogin = async ({ company = "acme-corp", oid, tid, ip }) => {
    const s = await call({ path: "/api/business/auth/login", query: { c: company }, ip }); if (s.status !== 302) return { start: s };
    const u = new URL(s.headers.location); idp.codes.set("code-" + u.searchParams.get("state").slice(0, 8), { challenge: u.searchParams.get("code_challenge"), nonce: u.searchParams.get("nonce"), oid, tid });
    const cb = await call({ path: "/api/business/auth/callback", query: { code: "code-" + u.searchParams.get("state").slice(0, 8), state: u.searchParams.get("state") }, ip }); return { start: s, cb, state: u.searchParams.get("state"), code: "code-" + u.searchParams.get("state").slice(0, 8) };
  };
  const cookieFrom = (res) => { const m = /__Host-vd_b=([^;]*)/.exec(res.headers["set-cookie"] || ""); return m ? m[1] : null; };
  return { brec, clock, store, chain, events, boot, companies, persons, bindings, idp, sessions, login, limiter, api, call, mkCompany, bindCompany, browserLogin, cookieFrom, secret };
}
const withCookie = (c) => ({ cookie: `${COOKIE}=${c}` });
const body = (r) => JSON.parse(r.body);

test("S1-01 full HTTP login: login -> IdP -> callback -> secure cookie -> /me (role, MFA from amr, CSRF token); company comes only from the signed binding", async () => {
  const w = world(); const { c } = await w.mkCompany(); const { r: b, res } = await w.bindCompany(); assert.equal(res.ok, true, JSON.stringify(res));
  const lead = await w.boot.get(c.firstLeadPersonId); const L = await w.browserLogin({ oid: lead.entraObjectId, tid: b.entraTenantId });
  assert.equal(L.cb.status, 302, JSON.stringify(L.cb)); const sc = L.cb.headers["set-cookie"];
  for (const f of ["__Host-vd_b=", "HttpOnly", "Secure", "SameSite=Lax", "Path=/"]) assert.ok(sc.includes(f), f); assert.ok(!/Domain=/i.test(sc), "__Host- prefix forbids Domain");
  const me = await w.call({ path: "/api/business/me", headers: withCookie(w.cookieFrom(L.cb)) }); assert.equal(me.status, 200); const m = body(me);
  assert.equal(m.role, "lead"); assert.equal(m.tenantId, "acme-corp"); assert.equal(m.personId, c.firstLeadPersonId); assert.equal(m.mfa, true); assert.equal(typeof m.csrf, "string");
  assert.equal((await w.call({ path: "/api/business/me" })).status, 401, "non-vacuity: no cookie, no access");
  for (const k of ["x-content-type-options", "strict-transport-security", "content-security-policy", "cache-control"]) assert.ok(me.headers[k], k);
});
test("S1-02 BIZ-001: with auto-provisioning OFF an unknown person is refused on the FIRST, SECOND and THIRD attempt, and NOTHING is written for them", async () => {
  const w = world(); await w.mkCompany(); const { r: b } = await w.bindCompany(); const stranger = guid();
  const before = (await w.store.list("person/")).length, pidxBefore = (await w.store.list("pidx/")).length;
  for (let i = 1; i <= 3; i++) { const L = await w.browserLogin({ oid: stranger, tid: b.entraTenantId }); assert.equal(L.cb.status, 403, "attempt " + i); assert.equal(body(L.cb).error, "not_provisioned"); assert.equal(L.cb.headers["set-cookie"], undefined, "no cookie on refusal"); }
  assert.equal((await w.store.list("person/")).length, before, "no person record created"); assert.equal((await w.store.list("pidx/")).length, pidxBefore, "no identity index created");
  assert.equal(await w.persons.findByEntra("acme-corp", stranger), null);
  // non-vacuity: once a lead provisions the person, the very same identity gets in
  const e = await w.persons.ensurePerson({ tenantId: "acme-corp", entraObjectId: stranger, role: "employee", actor: "admin:setup" }); assert.equal(e.ok, true);
  assert.equal((await w.browserLogin({ oid: stranger, tid: b.entraTenantId })).cb.status, 302);
});
test("S1-03 auto-provisioning ON creates ONLY employees (never technician/lead), idempotently", async () => {
  const w = world({ autoProvision: true }); await w.mkCompany(); const { r: b } = await w.bindCompany(); const oid = guid();
  const a = await w.browserLogin({ oid, tid: b.entraTenantId }); assert.equal(a.cb.status, 302); const again = await w.browserLogin({ oid, tid: b.entraTenantId }); assert.equal(again.cb.status, 302);
  const me = body(await w.call({ path: "/api/business/me", headers: withCookie(w.cookieFrom(a.cb)) })); assert.equal(me.role, "employee");
  assert.equal((await w.store.list("person/")).map((e) => e.value).filter((p) => p.entraObjectId === oid).length, 1, "same identity, one person");
  assert.equal((await w.persons.ensurePerson({ tenantId: "acme-corp", entraObjectId: guid(), role: "lead", actor: "login" })).ok, false, "a lead can never be created by a login path");
});
test("S1-04 tenant context: unbound / unknown companies look identical; a token from another directory is refused; the binding is one-to-one", async () => {
  const w = world(); await w.mkCompany(); await w.mkCompany({ tenantId: "globex-inc" });
  const unbound = await w.call({ path: "/api/business/auth/login", query: { c: "acme-corp" } }), unknown = await w.call({ path: "/api/business/auth/login", query: { c: "nope-corp" } });
  assert.equal(unbound.status, 404); assert.equal(unbound.body, unknown.body, "no oracle on which companies exist");
  const { r: ba } = await w.bindCompany(); const { r: bg } = await w.bindCompany({ tenantId: "globex-inc" });
  const oid = guid(); await w.persons.ensurePerson({ tenantId: "acme-corp", entraObjectId: oid, role: "employee", actor: "admin:setup" });
  // company A's login page, but the (valid, signed) token is from company B's directory: refused, no session
  w.idp.override = { tid: bg.entraTenantId }; const spoof = await w.browserLogin({ company: "acme-corp", oid, tid: ba.entraTenantId }); assert.equal(spoof.cb.status, 401); assert.equal(spoof.cb.headers["set-cookie"], undefined); w.idp.override = {};
  assert.ok(w.events.some((e) => e.type === "login_refused" && e.reason === "tenant_mismatch"));
  // the same person identity (oid) in company B is a different, unprovisioned person
  assert.equal((await w.browserLogin({ company: "globex-inc", oid, tid: bg.entraTenantId })).cb.status, 403);
  // one Entra tenant -> one company; one company -> one Entra tenant
  const dup = await w.bindCompany({ tenantId: "globex-inc", entraTenantId: ba.entraTenantId }); assert.equal(dup.res.reason, "company_already_bound");
  const w2 = world(); await w2.mkCompany(); await w2.mkCompany({ tenantId: "globex-inc" }); const first = await w2.bindCompany(); const steal = await w2.bindCompany({ tenantId: "globex-inc", entraTenantId: first.r.entraTenantId }); assert.equal(steal.res.reason, "entra_tenant_already_bound");
  const twice = await w2.bindCompany({ entraTenantId: guid() }); assert.equal(twice.res.reason, "company_already_bound");
});
test("S1-05 pending login is single-use, expiring and unguessable: replayed state, unknown state, expired state, wrong code", async () => {
  const w = world(); await w.mkCompany(); const { r: b } = await w.bindCompany(); const oid = guid(); await w.persons.ensurePerson({ tenantId: "acme-corp", entraObjectId: oid, role: "employee", actor: "admin:setup" });
  const L = await w.browserLogin({ oid, tid: b.entraTenantId }); assert.equal(L.cb.status, 302);
  assert.equal((await w.call({ path: "/api/business/auth/callback", query: { code: L.code, state: L.state } })).status, 401, "replayed callback");
  assert.equal((await w.call({ path: "/api/business/auth/callback", query: { code: "x", state: "A".repeat(43) } })).status, 401, "unknown state");
  assert.equal((await w.call({ path: "/api/business/auth/callback", query: { error: "access_denied", state: L.state } })).status, 401);
  const s = await w.call({ path: "/api/business/auth/login", query: { c: "acme-corp" } }); const st = new URL(s.headers.location).searchParams.get("state"); w.clock.t += 11 * 60_000;
  assert.equal((await w.call({ path: "/api/business/auth/callback", query: { code: "x", state: st } })).status, 401, "expired pending login");
  const s2 = await w.call({ path: "/api/business/auth/login", query: { c: "acme-corp" } }); const st2 = new URL(s2.headers.location).searchParams.get("state");
  assert.equal((await w.call({ path: "/api/business/auth/callback", query: { code: "wrong", state: st2 } })).status, 401, "wrong code"); assert.equal((await w.call({ path: "/api/business/auth/callback", query: { code: "wrong", state: st2 } })).status, 401, "state already burnt");
});
test("S1-06 sessions: tamper/forge/expire are refused; logout needs JSON + same Origin + CSRF and revokes on the SERVER; disabling a person ends the session; revokeAllFor works", async () => {
  const w = world(); await w.mkCompany(); const { r: b } = await w.bindCompany(); const oid = guid(); const pe = await w.persons.ensurePerson({ tenantId: "acme-corp", entraObjectId: oid, role: "employee", actor: "admin:setup" });
  const mk = async () => w.cookieFrom((await w.browserLogin({ oid, tid: b.entraTenantId })).cb); const me = (c) => w.call({ path: "/api/business/me", headers: withCookie(c) });
  const c = await mk(); assert.equal((await me(c)).status, 200);
  const [pl, sg] = c.split("."); const forgedPayload = b64u(JSON.stringify({ ...JSON.parse(Buffer.from(pl, "base64url")), p: "pr_" + "0".repeat(32) }));
  for (const bad of [forgedPayload + "." + sg, pl + "." + sg.slice(1) + "A", "garbage", pl, c + ".x", ""]) assert.equal((await me(bad)).status, 401, bad.slice(0, 20));
  const other = createSessionService({ store: w.store, secrets: { current: crypto.randomBytes(32) }, now: () => w.clock.t }).issue({ tenantId: "acme-corp", personId: pe.personId }); assert.equal((await me(other.cookie)).status, 401, "signed with another secret");
  const csrf = body(await me(c)).csrf, post = (hd) => w.call({ method: "POST", path: "/api/business/auth/logout", headers: { ...withCookie(c), ...hd } });
  assert.equal((await post({ origin: ORIGIN, "content-type": "application/json" })).status, 403, "no CSRF token"); assert.equal((await post({ origin: "https://evil.test", "content-type": "application/json", "x-csrf": csrf })).status, 403, "foreign origin");
  assert.equal((await post({ origin: ORIGIN, "content-type": "text/plain", "x-csrf": csrf })).status, 415); assert.equal((await post({ origin: ORIGIN, "content-type": "application/json", "x-csrf": "x" + csrf })).status, 403);
  const out = await post({ origin: ORIGIN, "content-type": "application/json", "x-csrf": csrf }); assert.equal(out.status, 200); assert.match(out.headers["set-cookie"], /Max-Age=0/);
  assert.equal((await me(c)).status, 401, "the OLD cookie is dead server-side after logout");
  const c2 = await mk(); assert.equal((await me(c2)).status, 200); w.clock.t += 1; await w.sessions.revokeAllFor("acme-corp", pe.personId); assert.equal((await me(c2)).status, 401, "revokeAllFor"); w.clock.t += 1; const c3 = await mk(); assert.equal((await me(c3)).status, 200, "a NEW login after the cut-off works");
  await w.persons.disable({ personId: pe.personId, actor: "admin:setup", reason: "left" }); assert.equal((await me(c3)).status, 401, "disabled person: next request refused"); assert.equal((await w.browserLogin({ oid, tid: b.entraTenantId })).cb.status, 401, "and cannot log in again");
  w.clock.t += 9 * H; assert.equal((await me(c)).status, 401, "expired");
});
test("S1-07 MFA is claimed only when the verified token says so (fail closed): no amr / password-only => mfa=false", async () => {
  const w = world(); await w.mkCompany(); const { r: b } = await w.bindCompany(); const oid = guid(); await w.persons.ensurePerson({ tenantId: "acme-corp", entraObjectId: oid, role: "employee", actor: "admin:setup" });
  for (const [amr, exp] of [[["pwd"], false], [undefined, false], [["mfa"], true], [["pwd", "mfa"], true], ["mfa", false]]) { w.idp.amr = amr; const L = await w.browserLogin({ oid, tid: b.entraTenantId }); const m = body(await w.call({ path: "/api/business/me", headers: withCookie(w.cookieFrom(L.cb)) })); assert.equal(m.mfa, exp, JSON.stringify(amr)); }
});
test("S1-08 limits: per-client limit holds; with NO address (BIZ-006) clients are not lumped into one bucket; the same fingerprint still shares", async () => {
  const w = world(); await w.mkCompany(); await w.bindCompany(); const hit = (ip, h = {}) => w.call({ path: "/api/business/auth/login", query: { c: "nope-corp" }, ip, headers: h });
  let last; for (let i = 0; i < 61; i++) last = await hit("198.51.100.9"); assert.equal(last.status, 429); assert.ok(last.headers["retry-after"]); assert.notEqual((await hit("198.51.100.10")).status, 429, "another address is unaffected");
  for (let i = 0; i < 61; i++) last = await hit("", { "user-agent": "A", "accept-language": "ar" }); assert.equal(last.status, 429, "one fingerprint is limited");
  assert.notEqual((await hit("", { "user-agent": "B", "accept-language": "fr" })).status, 429, "a different client with no address is NOT locked out by the first");
  assert.notEqual((await hit("unknown", { "user-agent": "C" })).status, 429, "the literal 'unknown' is not a shared bucket");
  assert.equal(clientKey("", { "x-nf-client-connection-ip": "192.0.2.7" }), "ip:192.0.2.7");
});
test("S1-09 tenant binding registry: only the owner's signature, every tamper refused, audit is mandatory, storage edits do not create or move a binding", async () => {
  const w = world(); await w.mkCompany(); const OTHER = generateSigningKey();
  assert.equal((await w.bindCompany({}, OTHER)).res.reason, "bad_signature");
  const good = w.brec({}); const sig = signBytes(canonicalJson(good), OWNER.privateKeyPem);
  for (const [why, r] of [["bad_record", { ...good, extra: 1 }], ["bad_schema", { ...good, schema: "x/1" }], ["bad_tenant", { ...good, tenantId: "../x" }], ["bad_entra_tenant", { ...good, entraTenantId: good.entraTenantId.toUpperCase() }], ["bad_times", { ...good, issuedAt: 0 }], ["bad_fingerprint", { ...good, ownerFingerprint: "z" }]]) assert.equal((await w.bindings.bind(r, sig)).reason, why);
  assert.equal((await w.bindings.bind({ ...good, entraTenantId: guid() }, sig)).reason, "bad_signature", "signed bytes are bound to the content");
  assert.equal((await w.bindCompany({ tenantId: "ghost-corp" })).res.reason, "company_not_registered");
  assert.equal((await w.bindCompany({ issuedAt: w.clock.t + 3600_000 })).res.reason, "not_yet_valid"); assert.equal((await w.bindCompany({ notAfter: w.clock.t - 1 })).res.reason, "expired"); assert.equal((await w.bindCompany({ notAfter: w.clock.t + 30 * 24 * H })).res.reason, "validity_too_long");
  const dead = world({ auditOk: false }); await dead.mkCompany(); const d = await dead.bindCompany(); assert.equal(d.res.reason, "audit_unavailable"); assert.equal(await dead.bindings.resolveEntraTenant(d.r.entraTenantId), null, "no durable audit => no binding");
  const ok = await w.bindCompany(); assert.equal(ok.res.ok, true); assert.equal(await w.bindings.resolveEntraTenant(ok.r.entraTenantId), "acme-corp"); assert.equal(await w.bindings.entraTenantOf("acme-corp"), ok.r.entraTenantId);
  assert.equal((await w.bindings.bind(ok.r, signBytes(canonicalJson(ok.r), OWNER.privateKeyPem))).created, false, "the same signed record again is idempotent");
  // a storage writer plants an index / edits the record: nothing resolves
  const fake = guid(); await w.store.putIfNew("tbidx/" + fake, { tenantId: "acme-corp", recordHash: "0".repeat(64) }); assert.equal(await w.bindings.resolveEntraTenant(fake), null);
  const e = await w.store.get("tbind/acme-corp"); await w.store.putIfMatch("tbind/acme-corp", { ...e.value, record: { ...e.value.record, entraTenantId: fake } }, e.etag); assert.equal(await w.bindings.resolveEntraTenant(ok.r.entraTenantId), null, "edited record fails the signature"); assert.equal(await w.bindings.entraTenantOf("acme-corp"), null);
});
test("S1-10 no secret/PII in the audit trail of logins; refusals carry reason codes only; weak/absent session secrets are refused at construction", async () => {
  const w = world(); await w.mkCompany(); const { r: b } = await w.bindCompany(); const oid = guid(); await w.browserLogin({ oid, tid: b.entraTenantId });
  const dump = JSON.stringify(w.events); for (const needle of [oid, "code_verifier", "nonce", "id_token", "state"]) assert.ok(!dump.includes(needle), "audit must not contain " + needle);
  assert.ok(w.events.some((e) => e.type === "login_refused" && e.reason === "not_provisioned"));
  for (const bad of [undefined, "short", Buffer.alloc(31)]) assert.throws(() => createSessionService({ store: w.store, secrets: { current: bad } }), /32 bytes/);
});
