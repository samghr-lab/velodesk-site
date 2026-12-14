/* TEST-ONLY HTTPS platform for the Windows test plan phases 4-7 (docs/design/S5-windows11-test-plan.md).
   It serves the REAL createDeviceApi over HTTPS with a THROWAWAY certificate, seeded with an in-memory company, in-memory store and the throwaway TEST keys written by make-test-config.mjs.
   Safety: refuses to start unless VELODESK_TEST_PLATFORM=1; binds 127.0.0.1 only; refuses a key directory that is not the TEST-ONLY one; nothing is persisted; no production key, no real company, no real device.
   The ONLY repair the harness confirms is `dns` (owner's per-fix confirmation for THIS throwaway harness; repository OWNER_CONFIRMED stays empty).
   A separate loopback CONTROL port (secret header) lets the test runner: issue enrolment tokens, approve the enrolled device, enqueue a dns order, publish signed test releases, switch hostile-response modes, read the request log.
   usage: VELODESK_TEST_PLATFORM=1 node test-platform.mjs --dir <cfgDir> (--cert c.pem --key k.pem | --pfx f.pfx --pass p) --hostname <device hostname> [--port 8443] [--control 8444] [--ready file] */
import https from "node:https"; import http from "node:http"; import fs from "node:fs"; import path from "node:path"; import crypto from "node:crypto"; import zlib from "node:zlib";
import { world, T } from "../../tests/helpers/attack-world.mjs";
import { createRunStart } from "../../lib/authority/run-start.mjs";
import { createOrderService } from "../../lib/platform/orders.mjs";
import { createDeviceAuth } from "../../lib/platform/device-auth.mjs";
import { createDeviceApi } from "../../lib/platform/device-http.mjs";
import { createLimiter } from "../../lib/platform/ratelimit.mjs";
import { createAgentUpdateService, RELEASE_SCHEMA } from "../../lib/platform/agent-update.mjs";
import { signBytes, canonicalJson } from "../../lib/integrity/manifest.mjs";
import { signExecRequest } from "../../lib/platform/exec-request.mjs";

const arg = (n, d) => { const i = process.argv.indexOf("--" + n); return i > 0 ? process.argv[i + 1] : d; };
if (process.env.VELODESK_TEST_PLATFORM !== "1") { console.error("refused: VELODESK_TEST_PLATFORM=1 is required (TEST-ONLY platform)"); process.exit(2); }
const dir = path.resolve(arg("dir", "")), keyFile = path.join(dir, "TEST-ONLY-private-keys.json");
if (!arg("dir") || !fs.existsSync(keyFile)) { console.error("refused: --dir must hold TEST-ONLY-private-keys.json from make-test-config.mjs"); process.exit(2); }
const keys = JSON.parse(fs.readFileSync(keyFile, "utf8")); if (!/throwaway TEST keys/.test(keys.WARNING || "")) { console.error("refused: not a TEST-ONLY key file"); process.exit(2); }
const host = String(arg("hostname", "")).toLowerCase(); if (!/^[a-z0-9-]{1,63}$/.test(host)) { console.error("refused: --hostname required"); process.exit(2); }
const tls = arg("pfx") ? { pfx: fs.readFileSync(arg("pfx")), passphrase: arg("pass", "") } : { cert: fs.readFileSync(arg("cert")), key: fs.readFileSync(arg("key")) };
const port = Number(arg("port", 8443)), ctlPort = Number(arg("control", 8444)), secret = crypto.randomBytes(24).toString("hex");
const pub = (priv) => crypto.createPublicKey(priv).export({ type: "spki", format: "pem" });

const w = await world({ startMs: Date.now() }); setInterval(() => { w.clock.t = Date.now(); }, 50).unref();   // real clock: the agent signs with real time
const strict = (e) => w.chain.append(e), settled = [], log = [], counts = {}, pending = [], enrolled = [], forged = []; let mode = "normal", lastOrder = null, tlsErrors = 0, canaryHits = 0, tcpConns = 0, tlsConns = 0;
const runStart = createRunStart({ store: w.store, authority: w.authority, devices: w.devices, auditStrict: strict, audit: w.chain.sink, now: w.now }), limiter = createLimiter({ store: w.store, now: w.now });
const orders = createOrderService({ store: w.store, devices: w.devices, runStart, authority: w.authority, signer: { kid: "x1", privateKeyPem: keys.exec }, auditStrict: strict, audit: w.chain.sink, limiter, persons: w.persons, now: w.now, autoGate: () => ({ open: true }) /* TEST ONLY: the gate is mandatory (P3b) and these tests exercise the order channel */, confirmed: Object.freeze({ dns: true }), opts: { autoPerDeviceFixPerDay: 50 } }); // TEST ONLY: the hardening run issues >3 dns orders per device per day (production default stays 3)
const auth = createDeviceAuth({ store: w.store, devices: w.devices, now: w.now }), updates = createAgentUpdateService({ store: w.store, releasePublicKeys: { r1: pub(keys.release) }, auditStrict: strict, now: w.now });
const api = createDeviceApi({ auth, orders, devices: w.devices, limiter, updates, onSettled: async (r) => { settled.push({ t: Date.now(), runId: r.runId, outcome: r.outcome, status: r.status, tenantId: r.tenantId }); }, now: w.now });
await orders.setAutoFixes({ tenantId: T, actorPersonId: w.P.lead1, fixes: ["dns"] }); await w.devices.addAllowList({ tenantId: T, hostnames: [host], actor: "admin:setup" });

const canary = http.createServer((q, a) => { canaryHits++; a.end("canary"); }); await new Promise((r) => canary.listen(0, "127.0.0.1", r)); const canaryUrl = "http://127.0.0.1:" + canary.address().port + "/evil";
const readBody = (q, cap = 1_048_576) => new Promise((res, rej) => { let n = 0; const c = []; q.on("data", (b) => { n += b.length; if (n > cap) { rej(new Error("too big")); q.destroy(); } else c.push(b); }); q.on("end", () => res(Buffer.concat(c).toString("utf8"))); q.on("error", rej); });

const server = https.createServer(tls, async (q, a) => {
  let body; try { body = await readBody(q); } catch { a.writeHead(413); return a.end(); }
  const route = String(q.url).split("?")[0], entry = { t: Date.now(), route, mode, device: q.headers["x-vd-device"] || null }; counts[route] = (counts[route] || 0) + 1;
  const done = (s) => { entry.status = s; log.push(entry); if (log.length > 500) log.shift(); };
  if (route.startsWith("/api/device/") && mode !== "normal" && !["tamper-download", "tamper-check-sig", "replay", "tamper-order", "hold-result"].includes(mode)) {
    if (mode === "big") { a.writeHead(200, { "content-type": "application/json" }); a.end("{\"pad\":\"" + "x".repeat(66 * 1024) + "\"}"); return done(200); }
    if (mode === "gzip") { a.writeHead(200, { "content-type": "application/json", "content-encoding": "gzip" }); a.end(zlib.gzipSync("{\"release\":null}")); return done(200); }
    if (mode === "redirect") { a.writeHead(302, { location: canaryUrl }); a.end(); return done(302); }
    if (mode === "endless") { a.writeHead(200, { "content-type": "application/json" }); const t = setInterval(() => { if (!a.write("y".repeat(65536))) return; }, 0); a.on("close", () => clearInterval(t)); return done(200); }
    if (mode === "drip") { a.writeHead(200, { "content-type": "application/json" }); const t = setInterval(() => a.write(" "), 500); a.on("close", () => clearInterval(t)); setTimeout(() => { clearInterval(t); a.end("{}"); }, 90_000).unref(); return done(200); }
  }
  if (mode === "hold-result" && route === "/api/device/result") { const tm = setTimeout(() => { try { a.writeHead(503); a.end(); } catch {} }, 120_000); a.on("close", () => clearTimeout(tm)); return done(0); }   // the platform never answers: the agent is stuck right after its run
  const r = await api({ method: q.method, path: route, headers: q.headers, body, ip: q.socket.remoteAddress });
  let out = r.body;
  try {
    if (route === "/api/device/enroll" && r.status === 200) { const j = JSON.parse(r.body); enrolled.push({ t: Date.now(), deviceId: j.deviceId, state: j.state }); if (j.state === "pending") pending.push({ deviceId: j.deviceId, fingerprint: j.fingerprint }); }
    if (route === "/api/device/claim" && r.status === 200) { const j = JSON.parse(r.body); if (!j.order && forged.length) { out = JSON.stringify({ order: forged.shift() }); a.writeHead(r.status, r.headers); a.end(out); return done(r.status); } if (mode === "replay" && lastOrder && !j.order) out = JSON.stringify({ order: lastOrder }); else if (j.order) { lastOrder = structuredClone(j.order); if (mode === "tamper-order") { j.order.fixId = "audio"; out = JSON.stringify(j); } } }
    if (route === "/api/device/update/download" && mode === "tamper-download" && r.status === 200) { const j = JSON.parse(r.body), b = Buffer.from(j.contentBase64, "base64"); b[b.length - 1] ^= 0x01; out = JSON.stringify({ contentBase64: b.toString("base64") }); }
    if (route === "/api/device/update/check" && mode === "tamper-check-sig" && r.status === 200) { const j = JSON.parse(r.body); if (j.release) { j.release.sig = (j.release.sig[0] === "A" ? "B" : "A") + j.release.sig.slice(1); out = JSON.stringify(j); } }
  } catch { /* keep the genuine response */ }
  a.writeHead(r.status, r.headers); a.end(out); done(r.status);
});
server.on("tlsClientError", () => { tlsErrors++; }); server.on("connection", () => { tcpConns++; }); server.on("secureConnection", () => { tlsConns++; });

const ctl = http.createServer(async (q, a) => {
  const send = (s, o) => { a.writeHead(s, { "content-type": "application/json" }); a.end(JSON.stringify(o)); };
  if (q.headers["x-test-control"] !== secret) return send(403, { error: "forbidden" });
  let b = {}; try { const t = await readBody(q, 4_000_000); b = t ? JSON.parse(t) : {}; } catch { return send(400, { error: "bad_json" }); }
  const p = String(q.url).split("?")[0];
  if (p === "/control/token") { const r = await w.devices.issueEnrollmentToken({ tenantId: T, deviceClass: b.deviceClass || "managed", actor: "admin:setup" }); return send(200, { token: r.token, ok: !!r.ok, reason: r.reason || null }); }
  if (p === "/control/revoke-token") { const r = await w.devices.revokeEnrollmentToken({ tenantId: T, token: String(b.token || ""), actor: "admin:setup" }); return send(200, { ok: !!r.ok, reason: r.reason || null }); }
  if (p === "/control/order") { const o = await orders.get(T, String(b.runId || "")); return send(200, { found: !!o, state: o && o.state, status: o && o.status }); }
  if (p === "/control/forge-order") {   // HARNESS ONLY: a validly SIGNED request that the real order service would never create (human-category fix, wrong device, expired): the agent must refuse it by ITS OWN policy
    const now = Date.now(), req = signExecRequest({ kid: "x1", tenantId: T, deviceId: String(b.deviceId), fixId: String(b.fixId), runId: "rn_" + crypto.randomBytes(16).toString("hex"), ticketNo: 7, category: b.category || "approved", approvalId: (b.category || "approved") === "approved" ? "ap_forged1" : null, issuedAt: now + Number(b.issuedOffsetMs || 0), notAfter: now + Number(b.notAfterOffsetMs || 240_000), nonce: crypto.randomBytes(32).toString("base64url") }, { privateKeyPem: keys.exec }); forged.push(req); return send(200, { queued: forged.length, runId: req.runId });
  }
  if (p === "/control/approve") { const out = []; while (pending.length) { const d = pending.shift(); out.push({ deviceId: d.deviceId, result: await w.devices.approve({ deviceId: d.deviceId, actor: "admin:setup", expectedFingerprint: d.fingerprint }) }); } return send(200, { approved: out }); }
  if (p === "/control/enqueue") { const r = await orders.enqueue({ tenantId: T, ticketNo: Number(b.ticketNo || 7), deviceId: String(b.deviceId || ""), fixId: String(b.fixId || ""), requesterRef: w.P.emp }); return send(200, { ok: !!r.ok, reason: r.reason || null, runId: r.runId || (r.order && r.order.runId) || null }); }
  if (p === "/control/publish") {
    const bytes = Buffer.from(String(b.contentBase64 || ""), "base64"), m = { schema: RELEASE_SCHEMA, kid: "r1", version: Number(b.version), minVersion: Number(b.minVersion || 1), notBefore: Date.now() - 5000, sha256: crypto.createHash("sha256").update(bytes).digest("hex"), size: bytes.length };
    const r = await updates.publish({ manifest: m, sig: signBytes(canonicalJson(m), keys.release), bytes }); return send(200, { ok: !!r.ok, reason: r.reason || null, sha256: m.sha256, size: m.size });
  }
  if (p === "/control/mode") { mode = String(b.mode || "normal"); return send(200, { mode }); }
  if (p === "/control/reset-log") { log.length = 0; for (const k of Object.keys(counts)) delete counts[k]; tlsErrors = 0; canaryHits = 0; tcpConns = 0; tlsConns = 0; return send(200, { ok: true }); }
  if (p === "/control/state") { const os = {}; const records = []; for (const e of enrolled) { const g = await w.devices.getActive(e.deviceId); records.push({ deviceId: e.deviceId, keyStorage: g.ok ? g.device.keyStorage : null, keyStorageAttested: g.ok ? g.device.keyStorageAttested : null }); } for (const s of settled) { const o = await orders.get(T, s.runId); os[s.runId] = o && o.state; } return send(200, { mode, counts, tlsErrors, tcpConns, tlsConns, canaryHits, pending: pending.length, enrolled, records, orderStates: os, settled, log: log.slice(-200), tenantId: T }); }
  if (p === "/control/shutdown") { send(200, { ok: true }); setTimeout(() => process.exit(0), 100); return; }
  send(404, { error: "not_found" });
});
await new Promise((r) => server.listen(port, "127.0.0.1", r)); await new Promise((r) => ctl.listen(ctlPort, "127.0.0.1", r));
const info = { port: server.address().port, control: ctl.address().port, secret, tenantId: T, hostname: host, startedAt: new Date().toISOString(), note: "TEST-ONLY platform" };
if (arg("ready")) fs.writeFileSync(arg("ready"), JSON.stringify(info)); console.log("test platform ready " + JSON.stringify({ ...info, secret: "<hidden>" }));
