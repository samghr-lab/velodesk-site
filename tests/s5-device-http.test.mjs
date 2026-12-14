/* S5a: the device HTTP surface and the secure-update service. Evidence: [simulated] pure handler, memory store, fake clock, Node crypto as the device. No real network/TLS. */
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { world, T, newRunId } from "./helpers/attack-world.mjs";
import { createRunStart } from "../lib/authority/run-start.mjs";
import { createOrderService } from "../lib/platform/orders.mjs";
import { createDeviceAuth, requestString } from "../lib/platform/device-auth.mjs";
import { createDeviceApi } from "../lib/platform/device-http.mjs";
import { createLimiter } from "../lib/platform/ratelimit.mjs";
import { createAgentUpdateService, RELEASE_SCHEMA } from "../lib/platform/agent-update.mjs";
import { verifyExecRequest } from "../lib/platform/exec-request.mjs";
import { signBytes, canonicalJson } from "../lib/integrity/manifest.mjs";
import { newDeviceKey, signResult } from "../lib/integrity/signed-result.mjs";
import { SCHEMA_V4, DNS_NAMES } from "../lib/fix/result-v4.mjs";
import { IDS, byId } from "../lib/fix/catalog.mjs";

const EXEC = newDeviceKey(), REL = newDeviceKey(), ALL = Object.fromEntries(IDS.map((f) => [f, true])), JSONH = { "content-type": "application/json" };
async function setup() {
  const w = await world(), strict = (e) => w.chain.append(e), settled = [];
  const runStart = createRunStart({ store: w.store, authority: w.authority, devices: w.devices, auditStrict: strict, audit: w.chain.sink, now: w.now }), limiter = createLimiter({ store: w.store, now: w.now });
  const orders = createOrderService({ store: w.store, devices: w.devices, runStart, authority: w.authority, signer: { kid: "x1", privateKeyPem: EXEC.privateKeyPem }, auditStrict: strict, audit: w.chain.sink, limiter, persons: w.persons, now: w.now, autoGate: () => ({ open: true }) /* TEST ONLY: the gate is mandatory (P3b) and these tests exercise the order channel */, confirmed: ALL });
  const auth = createDeviceAuth({ store: w.store, devices: w.devices, now: w.now }), updates = createAgentUpdateService({ store: w.store, releasePublicKeys: { r1: REL.publicKeyPem }, auditStrict: strict, now: w.now });
  const api = createDeviceApi({ auth, orders, devices: w.devices, limiter, updates, onSettled: async (r) => settled.push(r), now: w.now });
  const call = async (path, obj, { key = w.dk.privateKeyPem, id = w.deviceId, ts, nonce, raw, headers = JSONH, tamper } = {}) => { const body = raw !== undefined ? raw : JSON.stringify(obj), t = ts || String(w.clock.t), n = nonce || crypto.randomBytes(16).toString("base64url"); const h = { ...headers, "x-vd-device": id, "x-vd-ts": t, "x-vd-nonce": n, "x-vd-sig": signBytes(requestString({ method: "POST", path, ts: t, nonce: n, body }), key) }; return api({ method: "POST", path: tamper && tamper.path !== undefined ? tamper.path : path, headers: h, body: tamper && tamper.body !== undefined ? tamper.body : body, ip: "203.0.113.9" }); };
  return { w, orders, api, call, updates, settled, limiter };
}
const j = (r) => JSON.parse(r.body);
const v4 = (s, rq, o = {}) => signResult({ schema: SCHEMA_V4, mode: "dns", status: "success", adminRun: true, command: byId.dns.cmd, changesApplied: true, steps: [{ tool: "ipconfig", exitCode: 0 }], restorePoint: { status: "not_attempted" }, services: [], verification: [{ check: "dns_resolve", before: 0, after: DNS_NAMES.length, total: DNS_NAMES.length }], after: [], runId: rq.runId, nonce: rq.nonce, deviceId: s.w.deviceId, issuedAt: new Date(s.w.clock.t).toISOString(), ...o }, s.w.dk.privateKeyPem);

test("S5-H1 claim -> result over HTTP: unauthenticated / tampered / wrong-key / replayed calls are all the same 401; the genuine flow works and only {status} goes back to the device", async () => {
  const s = await setup(); await s.orders.setAutoFixes({ tenantId: T, actorPersonId: s.w.P.lead1, fixes: ["dns"] }); await s.orders.enqueue({ tenantId: T, ticketNo: 7, deviceId: s.w.deviceId, fixId: "dns", requesterRef: s.w.P.emp });
  assert.equal((await s.api({ method: "POST", path: "/api/device/claim", headers: JSONH, body: "{}" })).status, 401); const other = newDeviceKey(); assert.equal((await s.call("/api/device/claim", {}, { key: other.privateKeyPem })).status, 401);
  assert.equal((await s.call("/api/device/claim", {}, { tamper: { body: '{"x":1}' } })).status, 401, "body edited after signing"); assert.equal((await s.call("/api/device/claim", {}, { tamper: { path: "/api/device/result" } })).status, 401, "request replayed on another route");
  const n = "N".repeat(22); assert.equal((await s.call("/api/device/claim", { agentVersion: 1 }, { nonce: n })).status, 200); assert.equal((await s.call("/api/device/claim", { agentVersion: 1 }, { nonce: n })).status, 401, "replayed nonce");
  const c = await s.call("/api/device/claim", { agentVersion: 1 }); assert.equal(c.status, 200); assert.equal(j(c).order, null, "the order was already handed out by the first successful claim and is still live (busy)");
  s.w.clock.t += 11 * 60_000; const c2 = await s.call("/api/device/claim", {}); const rq = j(c2).order; assert.ok(rq, "after the delivery window lapsed it is re-issued with a fresh nonce"); assert.equal(verifyExecRequest(rq, { publicKeys: { x1: EXEC.publicKeyPem }, deviceId: s.w.deviceId, tenantId: T, now: s.w.clock.t }).ok, true);
  const r = await s.call("/api/device/result", v4(s, rq)); assert.deepEqual([r.status, j(r)], [200, { ok: true, status: "success" }]); assert.equal(s.settled.length, 1); assert.equal(s.settled[0].outcome, "close", "the platform side learns the verdict via onSettled");
  assert.equal((await s.call("/api/device/result", v4(s, rq))).status, 409, "a second submit is refused"); assert.equal(j(await s.call("/api/device/result", v4(s, rq))).error, "result_refused");
});
test("S5-H2 hygiene: JSON only, POST only, body cap, junk JSON, unknown route, revoked device, per-device rate limit, enrolment is limited and generic", async () => {
  const s = await setup(); assert.equal((await s.api({ method: "GET", path: "/api/device/claim", headers: JSONH, body: "" })).status, 405); assert.equal((await s.call("/api/device/claim", {}, { headers: { "content-type": "text/plain" } })).status, 415);
  assert.equal((await s.call("/api/device/claim", {}, { raw: "{not json" })).status, 400); assert.equal((await s.call("/api/device/claim", {}, { raw: "[]" })).status, 400); assert.equal((await s.call("/api/device/claim", {}, { raw: JSON.stringify({ pad: "x".repeat(70_000) }) })).status, 400); assert.equal((await s.call("/api/device/nope", {})).status, 404);
  let last; for (let i = 0; i < 61; i++) last = await s.call("/api/device/claim", {}); assert.equal(last.status, 429);
  const s2 = await setup(); await s2.w.devices.revoke({ deviceId: s2.w.deviceId, actor: "admin:ali", reason: "lost" }); assert.equal((await s2.call("/api/device/claim", {})).status, 401, "revoked: refused on the very next call");
  const bad = await s.api({ method: "POST", path: "/api/device/enroll", headers: JSONH, body: JSON.stringify({ token: "x".repeat(43), publicKeyPem: "no", hostname: "pc" }), ip: "198.51.100.1" }); assert.deepEqual([bad.status, j(bad)], [403, { error: "enrolment_refused" }]);
  let e; for (let i = 0; i < 11; i++) e = await s.api({ method: "POST", path: "/api/device/enroll", headers: JSONH, body: "{}", ip: "198.51.100.2" }); assert.equal(e.status, 429);
});
test("S5-H3 company binding over HTTP: a device of company B cannot receive or settle company A's work", async () => {
  const s = await setup(); await s.orders.setAutoFixes({ tenantId: T, actorPersonId: s.w.P.lead1, fixes: ["dns"] }); await s.orders.enqueue({ tenantId: T, ticketNo: 7, deviceId: s.w.deviceId, fixId: "dns", requesterRef: s.w.P.emp }); const rq = (await s.orders.claim({ device: (await s.w.devices.getActive(s.w.deviceId)).device })).order;
  const dkB = newDeviceKey(); await s.w.devices.addAllowList({ tenantId: "globex-inc", hostnames: ["pc-b"], actor: "admin:b" }); const tok = (await s.w.devices.issueEnrollmentToken({ tenantId: "globex-inc", deviceClass: "managed", actor: "admin:b" })).token; const en = await s.w.devices.enroll({ token: tok, publicKeyPem: dkB.publicKeyPem, keyStorage: "tpm", hostname: "pc-b" }); assert.equal(en.ok, true);
  const asB = (path, obj) => s.call(path, obj, { key: dkB.privateKeyPem, id: en.deviceId }); assert.equal(j(await asB("/api/device/claim", {})).order, null, "nothing for company B's device");
  const stolen = signResult({ ...v4(s, rq), deviceId: en.deviceId, sig: undefined }, dkB.privateKeyPem); assert.equal((await asB("/api/device/result", stolen)).status, 409); assert.equal((await s.orders.get(T, rq.runId)).state, "claimed", "company A's run is untouched");
});
test("S5-H4 secure update: signed release only; no rollback at publish; hash/size checked; planted records are not served; a device only sees newer versions", async () => {
  const s = await setup(); const bytes = Buffer.from("# agent v2\nWrite-Output 'hi'\n"), man = (o = {}) => ({ schema: RELEASE_SCHEMA, kid: "r1", version: 2, minVersion: 1, notBefore: s.w.clock.t - 1000, sha256: crypto.createHash("sha256").update(bytes).digest("hex"), size: bytes.length, ...o });
  const pub = (m, b = bytes, key = REL.privateKeyPem) => s.updates.publish({ manifest: m, sig: signBytes(canonicalJson(m), key), bytes: b });
  assert.equal((await pub(man(), bytes, newDeviceKey().privateKeyPem)).reason, "bad_signature"); assert.equal((await pub(man({ kid: "r9" }))).reason, "bad_signature", "unknown key id"); assert.equal((await pub(man(), Buffer.from("tampered"))).reason, "content_mismatch"); assert.equal((await pub({ ...man(), extra: 1 })).reason, "unexpected_fields");
  assert.equal((await pub(man({ notBefore: s.w.clock.t + 3600_000 }))).reason, "not_yet_valid"); assert.equal((await pub(man({ minVersion: 3 }))).reason, "bad_values"); assert.equal((await pub(man())).ok, true); assert.equal((await pub(man())).reason, "not_newer_than_latest", "same version again"); assert.equal((await pub(man({ version: 1 }))).reason, "not_newer_than_latest", "rollback at publish");
  const chk = async (v) => j(await s.call("/api/device/update/check", { currentVersion: v })); assert.equal((await chk(1)).release.manifest.version, 2); assert.equal((await chk(2)).release, null); assert.equal((await chk(7)).release, null, "never offered to a device that is already newer");
  const dl = j(await s.call("/api/device/update/download", { version: 2 })); assert.equal(Buffer.from(dl.contentBase64, "base64").toString(), bytes.toString()); assert.equal((await s.call("/api/device/update/download", { version: 99 })).status, 404);
  const e = await s.w.store.get("agentrel/v/2"); await s.w.store.putIfMatch("agentrel/v/2", { ...e.value, manifest: { ...e.value.manifest, sha256: "0".repeat(64) } }, e.etag); assert.equal((await chk(1)).release, null, "a record edited in storage fails its signature and is not served"); assert.equal((await s.call("/api/device/update/download", { version: 2 })).status, 404);
 
});
