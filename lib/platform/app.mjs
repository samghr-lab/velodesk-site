/* COMPOSITION ROOT (owner order P4): every service of the platform on one server, plus the pages in public/app. Knows nothing about scenario-gym: the trees, the engine and the rule router
   are INJECTED by tools/start.mjs (or a test). Everything persisted goes through the encrypted store (AES-256-GCM) over a single-process file store.
   It is not a deployment: no certificates, keys or hosting are created here; a non-loopback HOST needs TLS. The file store is a development store. */
import fs from "node:fs";
import path from "node:path";
import { createFileStore } from "../store/file-store.mjs";
import { createEncryptedStore, keyringFromEnv } from "../store/encrypted-store.mjs";
import { scopedStore } from "../store/tenant-store.mjs";
import { createSessionService } from "../identity/session.mjs";
import { createDeviceRegistry } from "../identity/device.mjs";
import { createOwnershipRegistry } from "../identity/device-ownership.mjs";
import { createPersonRegistry } from "../authority/persons.mjs";
import { createCompanyRegistry, COMPANY_SCHEMA } from "../authority/companies.mjs";
import { createMatrixService } from "../authority/matrix.mjs";
import { createPermitAuthority } from "../authority/authority.mjs";
import { createRunStart } from "../authority/run-start.mjs";
import { createAuditChain } from "../authority/audit-chain.mjs";
import { canonicalJson, signBytes, keyFingerprint, generateSigningKey } from "../integrity/manifest.mjs";
import { newDeviceKey } from "../integrity/signed-result.mjs";
import { agentApproval } from "../business/fix-registry.mjs";
import { createLimiter } from "./ratelimit.mjs";
import { createHttpServer } from "./http-server.mjs";
import { sessionAuthorizer, serverConfigFromEnv } from "./compose.mjs";
import { composeRepairs } from "./compose-repairs.mjs";
import { createDeskApi } from "./desk-http.mjs";
import { createDeskApprovals } from "./desk-approval.mjs";
import { createDeviceApi } from "./device-http.mjs";
import { createDeviceAuth } from "./device-auth.mjs";
import { createProbeService } from "./probe-service.mjs";
import { createBot, createBotApi, BOT_LIMITS } from "./bot-service.mjs";
import { createAiSettings, createAdminApi, platformOwnersFromEnv } from "./ai-settings.mjs";
import { createPolicyService, createPolicyApi } from "./policy-service.mjs";
import { createOnboardingApi } from "./onboarding.mjs";
import { createAccounts } from "./accounts.mjs";
import { createLocalAuthApi } from "./auth-local.mjs";
import { createAppApi } from "./app-api.mjs";
import { createSignup, createSignupApi } from "./signup.mjs";

export const PAGES = Object.freeze({ "/app/login": "login.html", "/app/support": "support.html", "/app/admin/ai": "admin-ai.html", "/app/admin/policy": "admin-policy.html", "/app/desk": "desk.html", "/app/onboard": "onboard.html", "/app/signup": "signup.html", "/app/permissions": "permissions.html", "/app/admin/signups": "admin-signups.html" });
const TYPES = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8" };
const CSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";
const BOOT = "platform/bootstrap";

/* stores + keys shared by the server and the bootstrap command */
export function openStores({ dataDir, env = process.env }) {
  const file = createFileStore(dataDir);
  let ring; try { ring = keyringFromEnv(env); } catch (e) { void file.close(); throw new Error("refused: set VD_STORE_KEYS and VD_STORE_KEY_CURRENT (node tools/bootstrap.mjs --new-keys prints a fresh set): " + e.message); }
  return { file, ring, store: createEncryptedStore({ store: file, keys: ring.keys, current: ring.current }) };
}
async function once(store, key, make) { let e = await store.get(key); if (!e) { await store.putIfNew(key, make()); e = await store.get(key); } return e.value; }

/* FIRST RUN: creates the owner's own company, the owner (its first lead) and a one-time activation code. Refused as soon as an owner exists: the marker is claimed atomically before anything else.
   This is a command run by somebody who already holds the data directory and the store keys; there is no HTTP route for it. */
export async function bootstrapOwner({ store, login, name = "Owner", tenantId = "velodesk-owner", company = "VeloDesk", now = () => Date.now(), ownerKeyExternal = false }) {
  if (await store.get(BOOT)) return { ok: false, reason: "already_bootstrapped" };
  if (!(await store.putIfNew(BOOT, { state: "creating", at: now() }))) return { ok: false, reason: "already_bootstrapped" };
  const release = async (reason) => { const e = await store.get(BOOT); if (e) await store.deleteIfMatch(BOOT, e.etag); return { ok: false, reason }; };
  const chain = createAuditChain({ store, now }), key = generateSigningKey();
  const bootstrapPersons = createPersonRegistry({ store, now, audit: chain.sink });
  const companies = createCompanyRegistry({ store, persons: bootstrapPersons, ownerPublicKeyPem: key.publicKeyPem, now, audit: chain.sink, auditStrict: (e) => chain.append(e) });
  const record = companyRecord({ tenantId, name: company, leadName: name, publicKeyPem: key.publicKeyPem, now: now() });
  const made = await companies.create(record, signBytes(canonicalJson(record), key.privateKeyPem));
  if (!made.ok) return release(made.reason);
  const accounts = createAccounts({ store, persons: bootstrapPersons, now, audit: chain.sink });
  const inv = await accounts.invite({ tenantId, personId: made.firstLeadPersonId, login, actor: "bootstrap" });
  if (!inv.ok) return release(inv.reason);
  await store.putIfNew("platform/owner-key", { publicKeyPem: key.publicKeyPem, privateKeyPem: ownerKeyExternal ? null : key.privateKeyPem });
  const e = await store.get(BOOT); await store.putIfMatch(BOOT, { state: "done", ownerPersonId: made.firstLeadPersonId, tenantId, at: now() }, e.etag);
  return { ok: true, ownerPersonId: made.firstLeadPersonId, tenantId, activationCode: inv.activationCode, login: inv.login, ...(ownerKeyExternal ? { ownerPrivateKeyPem: key.privateKeyPem } : {}) };
}
const uuid = () => globalThis.crypto.randomUUID();
export const companyRecord = ({ tenantId, name, leadName, publicKeyPem, now }) => ({ schema: COMPANY_SCHEMA, tenantId, name, issuedAt: now, notAfter: now + 3600_000, firstLead: { entraObjectId: uuid(), displayName: leadName }, ownerFingerprint: keyFingerprint(publicKeyPem) });

export async function buildApp({ env = process.env, dataDir = env.VD_DATA_DIR || "./.app-data", publicDir, trees, decide, verifyMap = {}, routeText, fetchImpl, now = () => Date.now(), origin = env.VD_ORIGIN || null } = {}) {
  if (!trees || typeof decide !== "function" || typeof routeText !== "function" || !publicDir) throw new Error("trees, decide, routeText and publicDir are required (injected)");
  const { host, port } = serverConfigFromEnv(env);
  const tls = env.VD_TLS_CERT && env.VD_TLS_KEY ? { cert: fs.readFileSync(env.VD_TLS_CERT), key: fs.readFileSync(env.VD_TLS_KEY) } : null;
  const simulation = env.VD_ENV !== "production";
  if (!simulation && (!tls || !origin?.startsWith("https://"))) throw new Error("refused: VD_ENV=production needs TLS and an https VD_ORIGIN");
  const { file, ring, store } = openStores({ dataDir, env });
  try {
    const boot = (await store.get(BOOT))?.value;
    if (!boot || boot.state !== "done") throw new Error("refused: not bootstrapped. Run: node tools/bootstrap.mjs --login <name>");
    const ownerKey = (await store.get("platform/owner-key")).value;
    const externalKey = env.VD_OWNER_KEY_FILE ? fs.readFileSync(env.VD_OWNER_KEY_FILE, "utf8") : null, ownerPrivate = externalKey || ownerKey.privateKeyPem;
    const owners = platformOwnersFromEnv(env).length ? platformOwnersFromEnv(env) : env.VD_PLATFORM_OWNERS ? [] : [boot.ownerPersonId]; // a set but unusable list means nobody
    const chain = createAuditChain({ store, now }), audit = chain.sink, auditStrict = (e) => chain.append(e);
    const companies = createCompanyRegistry({ store, persons: createPersonRegistry({ store, now, audit }), ownerPublicKeyPem: ownerKey.publicKeyPem, now, audit, auditStrict });
    const persons = createPersonRegistry({ store, now, audit, companies });
    const devices = createDeviceRegistry({ store, now, audit, companies });
    const limiter = createLimiter({ store, now });
    const sessionSecret = env.VD_SESSION_SECRET || (await once(store, "platform/session-secret", () => ({ s: generateSigningKey().privateKeyPem }))).s;
    const sessions = createSessionService({ store, secrets: { current: sessionSecret }, now });
    const accounts = createAccounts({ store, persons, now, audit });
    const signer = await once(store, "platform/exec-key", () => ({ kid: "x1", ...newDeviceKey() }));
    const matrices = createMatrixService({ store, persons, classify: agentApproval, now, audit });
    const authority = createPermitAuthority({ store, persons, matrices, devices, classify: agentApproval, now, audit, auditStrict });
    const runStart = createRunStart({ store, authority, devices, auditStrict, audit, now });
    const ownership = createOwnershipRegistry({ store, devices, persons, now, auditStrict, audit });
    const policy = createPolicyService({ store, trees, auditStrict, now });
    const settings = createAiSettings({ store: file, keys: ring.keys, current: ring.current, fetchImpl, audit, now });
    const probes = createProbeService({ store, now, audit });
    const repairs = composeRepairs({ store, now, audit, trees, decide, verifyMap, route: routeText, matrixFor: policy.matrixFor,
      orderDeps: { store, devices, runStart, authority, signer: { kid: signer.kid, privateKeyPem: signer.privateKeyPem }, auditStrict, audit, limiter, persons } });
    const approvals = createDeskApprovals({ authority, bridge: repairs.bridge, ownership, deskFor: repairs.deskFor, audit, now });
    const bot = createBot({ store, deskFor: repairs.deskFor, coordinatorFor: repairs.coordinatorFor, bridge: repairs.bridge, probes, ownership, devices, trees, decide, routeText, settings, matrixFor: policy.matrixFor, limiter, now, audit });
    probes.setListener(bot.onProbeFacts);

    /* last_seen = the last authenticated device request (written at most once a minute) */
    const seenKey = (d) => "seen/" + d, deviceAuth = createDeviceAuth({ store, devices, now });
    const auth = { ...deviceAuth, async verify(req) {
      const r = await deviceAuth.verify(req);
      if (r.ok && !(await signup.entitled(r.device.tenantId))) return { ok: false, reason: "company_suspended" };
      if (r.ok) { try { const s = scopedStore(store, r.device.tenantId), k = seenKey(r.device.deviceId), e = await s.get(k); if (!e) await s.putIfNew(k, { at: now() }); else if (now() - e.value.at >= 60_000) await s.putIfMatch(k, { at: now() }, e.etag); } catch { /* monitoring only */ } }
      return r;
    } };
    const seenOf = async (t, d) => { const e = await scopedStore(store, t).get(seenKey(d)); return e ? new Date(e.value.at).toISOString() : null; };
    const deviceApi = createDeviceApi({ auth, orders: repairs.orders, devices, limiter, probes, onSettled: repairs.onSettled, audit, now });

    const signRecord = ownerPrivate ? ({ tenantId, name, leadName }) => { const record = companyRecord({ tenantId, name, leadName, publicKeyPem: ownerKey.publicKeyPem, now: now() }); return { record, signature: signBytes(canonicalJson(record), ownerPrivate) }; } : null;
    const signup = signRecord ? createSignup({ store, now, companies, accounts, signRecord, limiter, audit, ownerTenantId: boot.tenantId }) : null;
    if (!signup) throw new Error("refused: the owner signing key is not available (VD_OWNER_KEY_FILE missing or stored key removed); sign-up and subscriptions need it");
    const local = ["http://127.0.0.1", "http://localhost"];
    const originList = () => (origin ? [origin] : local.map((o) => o + ":" + (http.server.address()?.port ?? port)));
    /* the authorizer needs one origin: accept the request's own when it is in the list */
    const baseAuthorize = async (req) => { const o = req.headers?.origin, list = originList(); return sessionAuthorizer({ sessions, persons, origin: list.includes(o) ? o : list[0] })(req); };
    const authorize = async (req) => { const a = await baseAuthorize(req); return a.ok && !(await signup.entitled(a.tenantId)) ? { ok: false } : a; }; // a suspended or expired company cannot act
    const origins = { includes: (o) => originList().includes(o), length: 1 };

    const onboarding = createOnboardingApi({ companies, persons, devices, ownership, authorize, ownerPersonIds: owners, accounts, audit,
      platformKey: signer.publicKeyPem,
      signRecord,
      stepUp: (a) => accounts.steppedUp({ personId: a.personId, sid: a.sid }) });
    const companiesList = async () => (await store.list("company/")).map((e) => ({ tenantId: e.value.tenantId, name: e.value.record.name, status: e.value.status }));

    const files = new Map();
    for (const f of fs.readdirSync(publicDir)) if (TYPES[path.extname(f)]) files.set(f, fs.readFileSync(path.join(publicDir, f)));
    const page = (name) => ({ status: 200, headers: { "content-type": TYPES[path.extname(name)], "cache-control": "no-store", "content-security-policy": CSP, "x-content-type-options": "nosniff", "x-frame-options": "DENY", "referrer-policy": "no-referrer" }, body: files.get(name) });
    const pages = async (req) => {
      if (req.method !== "GET") return { status: 405, body: "" };
      const p = req.path.replace(/\/+$/, "");
      if (p === "" || p === "/app") return { status: 302, headers: { location: "/app/login" }, body: "" };
      const name = PAGES[p] || (p.startsWith("/app/") ? p.slice(5) : null); // only names read at start-up: no path reaches the disk
      return name && files.has(name) ? page(name) : { status: 404, body: "not found" };
    };

    const http = createHttpServer({ host, tls, routes: [
      { prefix: "/api/auth", handler: createLocalAuthApi({ accounts, sessions, limiter, origins }) },
      { prefix: "/api/signup", handler: createSignupApi({ service: signup, authorize, ownerPersonIds: owners, stepUp: (a) => accounts.steppedUp({ personId: a.personId, sid: a.sid }), origins }) },
      { prefix: "/api/app", handler: createAppApi({ auditEntries: async () => chain.entries(Math.max(1, (await chain.head()).seq - 500)), entitled: signup.entitled, sessions, authorize, persons, accounts, devices, store, ownership, companiesList, policy, trees, settings, simulation, ownerPersonIds: owners, seenOf }) },
      { prefix: "/api/device", handler: deviceApi },
      { prefix: "/api/desk", handler: createDeskApi({ deskFor: repairs.deskFor, authorize, bridge: repairs.bridge, approvals }) },
      { prefix: "/api/bot", handler: createBotApi({ bot, authorize }), maxBody: BOT_LIMITS.bodyBytes },
      { prefix: "/api/admin", handler: createAdminApi({ settings, authorize, ownerPersonIds: owners, stepUp: (a) => accounts.steppedUp({ personId: a.personId, sid: a.sid }) }) },
      { prefix: "/api/policy", handler: createPolicyApi({ policy, authorize }) },
      { prefix: "/api/onboarding", handler: onboarding },
      { prefix: "/app", handler: pages },
      { prefix: "/", handler: async (req) => (req.path === "/" ? { status: 302, headers: { location: "/app/login" }, body: "" } : { status: 404, body: "not found" }) },
    ] });
    return {
      server: http.server, owners, simulation, services: { signup, store, persons, devices, ownership, accounts, companies, repairs, probes, settings },
      async listen(p = port) { const a = await http.listen(p); return a; },
      async close() { await http.close(); await file.close(); },
    };
  } catch (e) { await file.close(); throw e; }
}
