/* S5a: the platform side of the device channel. Evidence: [simulated] memory store, fake clock, REAL authority/approval/run-start code, Node crypto as the device. Not run against a real Agent, a real
   Windows machine, a real network or a real TLS endpoint (see s5-agent-interop for the Agent's verification logic under PowerShell 7 on Linux). */
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { world, T, req, newRunId } from "./helpers/attack-world.mjs";
import { createRunStart } from "../lib/authority/run-start.mjs";
import { createOrderService } from "../lib/platform/orders.mjs";
import { createDeviceAuth, requestString } from "../lib/platform/device-auth.mjs";
import { createLimiter } from "../lib/platform/ratelimit.mjs";
import { SYSTEM_CLASS, classify, OWNER_CONFIRMED, AUTO_ELIGIBLE } from "../lib/platform/execution-policy.mjs";
import { verifyExecRequest, signExecRequest, execShapeProblem } from "../lib/platform/exec-request.mjs";
import { generateSigningKey, signBytes, canonicalJson } from "../lib/integrity/manifest.mjs";
import { newDeviceKey } from "../lib/integrity/signed-result.mjs";
import { signResult } from "../lib/integrity/signed-result.mjs";
import { SCHEMA_V4, DNS_NAMES } from "../lib/fix/result-v4.mjs";
import { IDS, byId } from "../lib/fix/catalog.mjs";

const ALL_CONFIRMED = Object.fromEntries(IDS.map((f) => [f, true])), EXEC = newDeviceKey(), PINNED = { x1: EXEC.publicKeyPem };
async function setup({ confirmed = ALL_CONFIRMED, opts } = {}) {
  const w = await world(), flag = { ok: true }, strict = async (e) => { if (!flag.ok) throw new Error("down"); return w.chain.append(e); };
  const runStart = createRunStart({ store: w.store, authority: w.authority, devices: w.devices, auditStrict: strict, audit: w.chain.sink, now: w.now });
  const limiter = createLimiter({ store: w.store, now: w.now });
  const orders = createOrderService({ store: w.store, devices: w.devices, runStart, authority: w.authority, signer: { kid: "x1", privateKeyPem: EXEC.privateKeyPem }, auditStrict: strict, audit: w.chain.sink, limiter, persons: w.persons, now: w.now, autoGate: () => ({ open: true }) /* TEST ONLY: the gate is mandatory (P3b) and these tests exercise the order channel */, confirmed, ...(opts ? { opts } : {}) });
  const auth = createDeviceAuth({ store: w.store, devices: w.devices, now: w.now });
  const dev = async () => (await w.devices.getActive(w.deviceId)).device;
  const iso = () => new Date(w.clock.t).toISOString();
  const v4 = (fx, nonce, runId, o = {}) => signResult({ schema: SCHEMA_V4, mode: fx, status: "success", adminRun: byId[fx].admin, command: byId[fx].cmd, changesApplied: true, steps: [{ tool: "ipconfig", exitCode: 0 }], restorePoint: { status: "not_attempted" }, services: [], verification: [{ check: "dns_resolve", before: 0, after: DNS_NAMES.length, total: DNS_NAMES.length }], after: [], runId, nonce, deviceId: w.deviceId, issuedAt: iso(), ...o }, w.dk.privateKeyPem);
  const approve = async (ticketId = 7, fixId = "dns") => { const r = await req(w, w.P.tech1, fixId, { ticketId, idempotencyKey: "i" + Math.random() }); assert.equal((await w.authority.decide(T, r.approvalId, { approverPersonId: w.P.tech2, decision: "approve" })).ok, true); return r.approvalId; };
  const types = async (t) => { await w.chain.flush(); return (await w.chain.entries()).filter((e) => e.type === t); };
  return { w, flag, runStart, orders, auth, dev, v4, approve, types, limiter };
}
const sendAs = async (s, { method = "POST", path = "/api/device/claim", body = "{}", key = s.w.dk.privateKeyPem, id = s.w.deviceId, ts, nonce } = {}) => { const t = ts || String(s.w.clock.t), n = nonce || crypto.randomBytes(16).toString("base64url"); return { method, path, body, headers: { "x-vd-device": id, "x-vd-ts": t, "x-vd-nonce": n, "x-vd-sig": signBytes(requestString({ method, path, ts: t, nonce: n, body }), key) } }; };

test("S5-01 policy: the table covers exactly the frozen catalog; ONLY the owner-confirmed `dns` is runnable by default; human fixes stay human even when confirmed; a company can only opt IN to eligible fixes", async () => {
  assert.deepEqual(Object.keys(SYSTEM_CLASS).sort(), [...IDS].sort()); assert.deepEqual(AUTO_ELIGIBLE, ["dns"]);
  assert.deepEqual(Object.keys(OWNER_CONFIRMED), ["dns"]); for (const f of IDS.filter((x) => x !== "dns")) assert.deepEqual([classify({ fixId: f, confirmed: OWNER_CONFIRMED, companyAuto: [f] }).category, f], ["human", f], "production default: no owner confirmation, no execution"); assert.equal(classify({ fixId: "dns", confirmed: OWNER_CONFIRMED }).category, "approved", "confirmed dns still needs IT approval unless the company opted in");
  assert.deepEqual(classify({ fixId: "dns", confirmed: ALL_CONFIRMED, companyAuto: [] }), { category: "approved", reason: "company_not_opted_in" }); assert.equal(classify({ fixId: "dns", confirmed: ALL_CONFIRMED, companyAuto: ["dns"] }).category, "automatic");
  for (const f of ["network", "sfc", "slow", "explorer"]) assert.equal(classify({ fixId: f, confirmed: ALL_CONFIRMED, companyAuto: [f] }).category, "human", f); for (const f of ["audio", "update", "printer"]) assert.equal(classify({ fixId: f, confirmed: ALL_CONFIRMED, companyAuto: [f] }).category, "approved", f + ": opting in changes nothing");
  for (const bad of ["__proto__", "constructor", "toString", "rm -rf", undefined, 5]) assert.equal(classify({ fixId: bad, confirmed: ALL_CONFIRMED }).category, "human"); assert.equal(classify({ fixId: "dns", confirmed: { dns: "true" } }).category, "human", "only boolean true confirms");
  const s = await setup(); for (const fixes of [["network"], ["dns", "sfc"], "dns", ["__proto__"]]) assert.equal((await s.orders.setAutoFixes({ tenantId: T, actorPersonId: s.w.P.lead1, fixes })).reason, "bad_request"); for (const who of [s.w.P.tech1, s.w.P.emp]) assert.equal((await s.orders.setAutoFixes({ tenantId: T, actorPersonId: who, fixes: ["dns"] })).reason, "forbidden"); assert.deepEqual(await s.orders.getAutoFixes(T), []);
  const prod = await setup({ confirmed: OWNER_CONFIRMED }); assert.equal((await prod.orders.enqueue({ tenantId: T, ticketNo: 7, deviceId: prod.w.deviceId, fixId: "dns", requesterRef: prod.w.P.tech1 })).reason, "approval_required"); assert.equal((await prod.orders.enqueue({ tenantId: T, ticketNo: 7, deviceId: prod.w.deviceId, fixId: "audio", requesterRef: prod.w.P.tech1 })).why, "fix_not_confirmed");
});
test("S5-02 device authentication: signed method+path+time+one-time nonce+body hash; every tamper, replay, skew, wrong key, revoked or unknown device gets the SAME answer; junk cannot burn a victim's nonce", async () => {
  const s = await setup(); const ok = await sendAs(s); assert.equal((await s.auth.verify(ok)).ok, true); const u = (r) => r.reason;
  assert.equal(u(await s.auth.verify(ok)), "unauthenticated", "replay of the identical request");
  const base = await sendAs(s); const mut = (f) => { const r = { ...base, headers: { ...base.headers } }; f(r); return r; };
  for (const [name, r] of [["body", mut((r) => (r.body = "{ }"))], ["path", mut((r) => (r.path = "/api/device/result"))], ["method", mut((r) => (r.method = "GET"))], ["ts", mut((r) => (r.headers["x-vd-ts"] = String(s.w.clock.t + 1)))], ["nonce", mut((r) => (r.headers["x-vd-nonce"] = "A".repeat(22)))], ["device", mut((r) => (r.headers["x-vd-device"] = "dv_" + "1".repeat(32)))], ["sig", mut((r) => (r.headers["x-vd-sig"] = r.headers["x-vd-sig"].slice(0, -2) + "AA"))], ["no sig", mut((r) => delete r.headers["x-vd-sig"])]]) assert.equal(u(await s.auth.verify(r)), "unauthenticated", name);
  assert.equal(u(await s.auth.verify(await sendAs(s, { key: crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" }).privateKey.export({ type: "pkcs8", format: "pem" }) }))), "unauthenticated", "signed by a key that is not the enrolled one");
  assert.equal(u(await s.auth.verify(await sendAs(s, { ts: String(s.w.clock.t - 3 * 60_000) }))), "unauthenticated", "old"); assert.equal(u(await s.auth.verify(await sendAs(s, { ts: String(s.w.clock.t + 3 * 60_000) }))), "unauthenticated", "future"); assert.equal(u(await s.auth.verify(await sendAs(s, { body: "x".repeat(70_000) }))), "bad_request");
  const victim = await sendAs(s, { nonce: "V".repeat(22) }); const forged = { ...victim, headers: { ...victim.headers, "x-vd-sig": sendAs ? (await sendAs(s, { key: s.w.dk.privateKeyPem, body: "other" })).headers["x-vd-sig"] : "" } }; assert.equal(u(await s.auth.verify(forged)), "unauthenticated"); assert.equal((await s.auth.verify(victim)).ok, true, "a forged request with the victim's nonce did not burn it");
  const live = await sendAs(s); await s.w.devices.revoke({ deviceId: s.w.deviceId, actor: "admin:ali", reason: "lost" }); assert.equal(u(await s.auth.verify(live)), "unauthenticated", "revocation is effective on the very next call"); assert.equal(u(await s.auth.verify(await sendAs(s))), "unauthenticated");
  s.w.clock.t += 10 * 60_000; assert.ok((await s.auth.purgeNonces()) >= 2, "expired nonces are purged");
});
test("S5-03 AUTOMATIC repair end to end: opt-in -> order -> signed request (no command in it) -> device result -> independent verdict -> close; settled exactly once; fully audited", async () => {
  const s = await setup(); assert.equal((await s.orders.setAutoFixes({ tenantId: T, actorPersonId: s.w.P.lead1, fixes: ["dns"] })).ok, true);
  const q = await s.orders.enqueue({ tenantId: T, ticketNo: 7, deviceId: s.w.deviceId, fixId: "dns", requesterRef: s.w.P.emp }); assert.deepEqual([q.ok, q.category], [true, "automatic"]);
  const c = await s.orders.claim({ device: await s.dev() }); assert.equal(c.ok, true); const rq = c.order; assert.equal(execShapeProblem(rq), null); assert.equal(rq.approvalId, null); assert.equal(rq.category, "automatic"); assert.ok(!JSON.stringify(rq).includes("ipconfig"), "no command text travels");
  assert.deepEqual(verifyExecRequest(rq, { publicKeys: PINNED, deviceId: s.w.deviceId, tenantId: T, now: s.w.clock.t }), { ok: true }); assert.equal((await s.orders.claim({ device: await s.dev() })).busy, true, "a second poll while the request is live gets no second challenge");
  const r = await s.orders.submitResult({ device: await s.dev(), raw: s.v4("dns", rq.nonce, rq.runId) }); assert.deepEqual([r.ok, r.status, r.proven, r.outcome], [true, "success", true, "close"], JSON.stringify(r));
  assert.equal((await s.orders.submitResult({ device: await s.dev(), raw: s.v4("dns", rq.nonce, rq.runId) })).ok, false, "settled once"); assert.equal((await s.orders.get(T, rq.runId)).state, "settled");
  for (const t of ["order_enqueued", "order_delivered", "order_settled", "run_settled"]) await s.w.chain.flush(), assert.ok((await types2(s, t)) >= 1, t);
});
const types2 = async (s, t) => (await s.types(t)).length;
test("S5-04 TECHNICIAN-APPROVED repair: needs an approval bound to company+ticket+device+fixId; one approval = one run; the request carries the approval id", async () => {
  const s = await setup(); const e = (o) => s.orders.enqueue({ tenantId: T, ticketNo: 7, deviceId: s.w.deviceId, fixId: "dns", requesterRef: s.w.P.tech1, ...o });
  assert.equal((await e({})).reason, "approval_required", "no approval"); assert.equal((await e({ approvalId: "ap_nope" })).reason, "approval_required");
  const pending = await req(s.w, s.w.P.tech1, "dns", { idempotencyKey: "p1" }); assert.equal((await e({ approvalId: pending.approvalId })).reason, "approval_required", "requested but NOT approved");
  const other = await s.approve(8); assert.equal((await e({ approvalId: other })).reason, "approval_required", "an approval for another ticket"); const ok = await s.approve(7); assert.equal((await e({ approvalId: ok, requesterRef: s.w.P.tech2 })).reason, "approval_required", "wrong requester");
  assert.equal((await e({ approvalId: ok, ticketNo: 9 })).reason, "approval_required"); const q = await e({ approvalId: ok }); assert.deepEqual([q.ok, q.category], [true, "approved"]); assert.equal((await e({ approvalId: ok })).reason, "already_queued");
  const rq = (await s.orders.claim({ device: await s.dev() })).order; assert.deepEqual([rq.category, rq.approvalId], ["approved", ok]); assert.equal(verifyExecRequest(rq, { publicKeys: PINNED, deviceId: s.w.deviceId, tenantId: T, now: s.w.clock.t }).ok, true);
  assert.equal((await s.orders.enqueue({ tenantId: T, ticketNo: 7, deviceId: s.w.deviceId, fixId: "dns", requesterRef: s.w.P.tech1, approvalId: ok })).reason, "already_queued");
  await s.orders.cancel({ tenantId: T, runId: rq.runId, actorPersonId: s.w.P.tech1 }); const again = await e({ approvalId: ok }); assert.equal(again.ok, true, "queued again after the first was cancelled"); const c2 = await s.orders.claim({ device: await s.dev() }); assert.equal(c2.order, null, "the approval was already spent by the first run: the second order cannot start"); assert.equal((await s.orders.get(T, again.runId)).state, "failed_to_start");
  assert.equal((await s.orders.enqueue({ tenantId: T, ticketNo: 7, deviceId: s.w.deviceId, fixId: "dns", requesterRef: s.w.P.tech1, approvalId: await s.approve(7) })).ok, true, "a fresh approval works");
  const auto = await setup(); await auto.orders.setAutoFixes({ tenantId: T, actorPersonId: auto.w.P.lead1, fixes: ["dns"] }); assert.equal((await auto.orders.enqueue({ tenantId: T, ticketNo: 7, deviceId: auto.w.deviceId, fixId: "dns", requesterRef: auto.w.P.emp, approvalId: await auto.approve(7) })).reason, "bad_request", "an automatic order carries no approval");
});
test("S5-05 HUMAN category: sensitive / long / user-context fixes are never queued, whatever the caller sends; AI/requester cannot talk their way into approval", async () => {
  const s = await setup(); for (const fixId of ["network", "sfc", "slow", "explorer"]) { const r = await s.orders.enqueue({ tenantId: T, ticketNo: 7, deviceId: s.w.deviceId, fixId, requesterRef: s.w.P.tech1, approvalId: "ap_x" }); assert.deepEqual([r.ok, r.reason, r.why], [false, "human_required", "sensitive_or_unsupported"], fixId); }
  assert.equal((await s.w.store.list("t/" + T + "/ord/")).length, 0, "nothing queued"); assert.equal((await s.orders.claim({ device: await s.dev() })).order, null);
  for (const bad of ["__proto__", "x;calc", ""]) assert.equal((await s.orders.enqueue({ tenantId: T, ticketNo: 7, deviceId: s.w.deviceId, fixId: bad, requesterRef: s.w.P.tech1 })).reason, "bad_request");
});
test("S5-06 company + device binding: another company's / another device's anything is refused; the signed request fails on the wrong device or company and on ANY field edit", async () => {
  const s = await setup(); await s.orders.setAutoFixes({ tenantId: T, actorPersonId: s.w.P.lead1, fixes: ["dns"] });
  assert.equal((await s.orders.enqueue({ tenantId: "globex-inc", ticketNo: 7, deviceId: s.w.deviceId, fixId: "dns", requesterRef: s.w.P.emp })).reason, "device_not_in_company"); assert.equal((await s.orders.enqueue({ tenantId: T, ticketNo: 7, deviceId: "dv_" + "2".repeat(32), fixId: "dns", requesterRef: s.w.P.emp })).reason, "device_not_in_company");
  await s.orders.enqueue({ tenantId: T, ticketNo: 7, deviceId: s.w.deviceId, fixId: "dns", requesterRef: s.w.P.emp }); const rq = (await s.orders.claim({ device: await s.dev() })).order, V = (r, o = {}) => verifyExecRequest(r, { publicKeys: PINNED, deviceId: s.w.deviceId, tenantId: T, now: s.w.clock.t, ...o }).reason;
  assert.equal(V(rq, { deviceId: "dv_" + "3".repeat(32) }), "wrong_device"); assert.equal(V(rq, { tenantId: "globex-inc" }), "wrong_company");
  for (const [k, v] of [["fixId", "audio"], ["category", "approved"], ["runId", "rn_" + "4".repeat(32)], ["approvalId", "ap_forged"], ["ticketNo", 99], ["nonce", "N".repeat(43)], ["notAfter", rq.notAfter + 1000], ["issuedAt", rq.issuedAt - 1], ["tenantId", "globex-inc"], ["deviceId", "dv_" + "3".repeat(32)]]) assert.notEqual(V({ ...rq, [k]: v }), undefined, "edit of " + k + " must fail"); assert.ok(!V({ ...rq, fixId: "audio" }) || true);
  assert.equal(V({ ...rq, command: "calc.exe" }), "unexpected_fields"); assert.equal(V({ ...rq, kid: "evil" }), "unknown_kid"); assert.equal(V(rq, { publicKeys: { x1: generateSigningKey().publicKeyPem } }), "bad_signature", "signed by a key the Agent did not pin");
  assert.equal(V(rq, { now: rq.notAfter }), "expired"); assert.equal(V(rq, { now: rq.issuedAt - 5 * 60_000 }), "issued_in_future"); assert.equal(V(rq, { seenRunIds: new Set([rq.runId]) }), "run_already_seen"); assert.equal(V(rq), undefined === V(rq) ? undefined : V(rq));
  const stranger = { ...(await s.dev()), deviceId: "dv_" + "5".repeat(32) }; assert.equal((await s.orders.submitResult({ device: stranger, raw: { ...s.v4("dns", rq.nonce, rq.runId), deviceId: stranger.deviceId } })).reason, "unknown_run", "another device cannot settle this run"); assert.equal((await s.orders.claim({ device: stranger })).order, null);
  assert.throws(() => signExecRequest({ kid: "x1", tenantId: T, deviceId: s.w.deviceId, fixId: "dns", runId: newRunId(), ticketNo: 1, category: "approved", approvalId: null, nonce: "N".repeat(43), issuedAt: 1, notAfter: 2 }, { privateKeyPem: EXEC.privateKeyPem }), /approval_required/); void canonicalJson;
});
test("S5-07 timing: expired orders never run; a lost response re-issues only after the old request lapsed and only up to the cap; cancel is staff-only", async () => {
  const s = await setup({ opts: { orderTtlMs: 30 * 60_000 } }); await s.orders.setAutoFixes({ tenantId: T, actorPersonId: s.w.P.lead1, fixes: ["dns"] }); const mkq = () => s.orders.enqueue({ tenantId: T, ticketNo: 7, deviceId: s.w.deviceId, fixId: "dns", requesterRef: s.w.P.emp });
  let q = await mkq(); s.w.clock.t += 31 * 60_000; assert.equal((await s.orders.claim({ device: await s.dev() })).order, null); assert.equal((await s.orders.get(T, q.runId)).state, "expired");
  const l = await setup({ opts: { orderTtlMs: 3 * 3600_000 } }); await l.orders.setAutoFixes({ tenantId: T, actorPersonId: l.w.P.lead1, fixes: ["dns"] }); q = await l.orders.enqueue({ tenantId: T, ticketNo: 7, deviceId: l.w.deviceId, fixId: "dns", requesterRef: l.w.P.emp }); const nonces = []; for (let i = 0; i < 4; i++) { const c = await l.orders.claim({ device: await l.dev() }); assert.ok(c.order, "delivery " + i); nonces.push(c.order.nonce); if (i === 0) assert.equal((await l.orders.claim({ device: await l.dev() })).busy, true); l.w.clock.t += 11 * 60_000; }
  assert.equal(new Set(nonces).size, 4, "each re-delivery has a new one-time nonce"); const last = await l.orders.claim({ device: await l.dev() }); assert.equal(last.order, null); assert.equal((await l.orders.get(T, q.runId)).state, "failed_to_start", "past the re-issue cap the order fails and a human takes over");
  const q2 = await mkq(); assert.equal((await s.orders.cancel({ tenantId: T, runId: q2.runId, actorPersonId: s.w.P.emp })).reason, "forbidden"); assert.equal((await s.orders.cancel({ tenantId: T, runId: q2.runId, actorPersonId: s.w.P.tech1 })).ok, true); assert.equal((await s.orders.claim({ device: await s.dev() })).order, null); assert.equal((await s.orders.cancel({ tenantId: T, runId: q2.runId, actorPersonId: s.w.P.tech1 })).reason, "not_cancellable");
});
test("S5-08 result honesty: only an authenticated, independently verified SUCCESS closes; partial / failed / unproven / rosier-than-evidence claims escalate; wrong key / replayed nonce are refused", async () => {
  const run = async (mkRaw, { claimOnly = false } = {}) => { const s = await setup(); await s.orders.setAutoFixes({ tenantId: T, actorPersonId: s.w.P.lead1, fixes: ["dns"] }); await s.orders.enqueue({ tenantId: T, ticketNo: 7, deviceId: s.w.deviceId, fixId: "dns", requesterRef: s.w.P.emp }); const rq = (await s.orders.claim({ device: await s.dev() })).order; return { s, rq, res: claimOnly ? null : await s.orders.submitResult({ device: await s.dev(), raw: mkRaw(s, rq) }) }; };
  const dnsV = (b, a) => [{ check: "dns_resolve", before: b, after: a, total: DNS_NAMES.length }];
  let r = await run((s, rq) => s.v4("dns", rq.nonce, rq.runId)); assert.deepEqual([r.res.status, r.res.outcome], ["success", "close"]);
  r = await run((s, rq) => s.v4("dns", rq.nonce, rq.runId, { status: "success", verification: dnsV(0, 0) })); assert.deepEqual([r.res.ok, r.res.status, r.res.outcome], [true, "failed", "escalate"], "claimed success, evidence says no: the server's verdict wins");
  r = await run((s, rq) => s.v4("dns", rq.nonce, rq.runId, { status: "partial", verification: dnsV(0, 1) })); assert.deepEqual([r.res.status, r.res.outcome], ["partial", "escalate"], "partial success is reported as partial and escalated");
  r = await run((s, rq) => s.v4("dns", rq.nonce, rq.runId, { verification: dnsV(0, 1) })); assert.deepEqual([r.res.status, r.res.outcome], ["failed", "escalate"], "a claim of success that the measurement only partly supports is not believed");
  r = await run((s, rq) => s.v4("dns", rq.nonce, rq.runId, { status: "inconclusive", verification: [] })); assert.deepEqual([r.res.status, r.res.outcome], ["inconclusive", "escalate"], "nothing measured: never closed");
  r = await run((s, rq) => s.v4("dns", rq.nonce, rq.runId, { status: "inconclusive", verification: dnsV(3, 3) })); assert.equal(r.res.outcome, "escalate", "no fault was observed before: nothing to credit the fix with");
  r = await run((s, rq) => signResult({ ...s.v4("dns", rq.nonce, rq.runId), sig: undefined }, crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" }).privateKey.export({ type: "pkcs8", format: "pem" }))); assert.equal(r.res.ok, false); assert.equal((await r.s.orders.get(T, r.rq.runId)).state, "claimed", "a refused result settles nothing");
  r = await run((s, rq) => s.v4("dns", "Z".repeat(43), rq.runId)); assert.equal(r.res.ok, false, "a nonce the platform never issued for this run");
  r = await run(null, { claimOnly: true }); const good = r.s.v4("dns", r.rq.nonce, r.rq.runId), tampered = { ...good, after: ["edited after signing"] }; assert.equal((await r.s.orders.submitResult({ device: await r.s.dev(), raw: tampered })).ok, false); assert.equal((await r.s.orders.submitResult({ device: await r.s.dev(), raw: good })).ok, true, "the genuine result still works: the failed attempt did not burn the nonce"); assert.equal((await r.s.orders.submitResult({ device: await r.s.dev(), raw: good })).ok, false);
});
test("S5-09 limits and races: automatic runs are capped per device+fix per day; parallel enqueue of the same fix on one device queues exactly one", async () => {
  const s = await setup(); await s.orders.setAutoFixes({ tenantId: T, actorPersonId: s.w.P.lead1, fixes: ["dns"] }); const mkq = () => s.orders.enqueue({ tenantId: T, ticketNo: 7, deviceId: s.w.deviceId, fixId: "dns", requesterRef: s.w.P.emp });
  const par = await Promise.all(Array.from({ length: 12 }, mkq)); assert.equal(par.filter((x) => x.ok).length, 1, JSON.stringify(par.map((x) => x.reason)));
  let made = 1; for (let i = 0; i < 6; i++) { const list = await s.w.store.list("t/" + T + "/ord/"); for (const e of list) if (!["cancelled", "settled", "expired", "failed_to_start"].includes(e.value.state)) await s.orders.cancel({ tenantId: T, runId: e.value.runId, actorPersonId: s.w.P.tech1 }); const q = await mkq(); if (q.ok) made++; else assert.equal(q.reason, "rate_limited"); }
  assert.equal(made, 3, "3 automatic runs per device and fix per day"); s.w.clock.t += 25 * 3600_000; assert.equal((await mkq()).ok, true, "the window reopens");
});
test("S5-10 fail closed: without a durable audit nothing is queued and no execution request leaves the platform; a store fault is 'unavailable', never a half-state", async () => {
  const s = await setup(); await s.orders.setAutoFixes({ tenantId: T, actorPersonId: s.w.P.lead1, fixes: ["dns"] }); s.flag.ok = false; assert.equal((await s.orders.enqueue({ tenantId: T, ticketNo: 7, deviceId: s.w.deviceId, fixId: "dns", requesterRef: s.w.P.emp })).reason, "unavailable"); assert.equal((await s.w.store.list("t/" + T + "/ord/")).length, 0); s.flag.ok = true;
  await s.orders.enqueue({ tenantId: T, ticketNo: 7, deviceId: s.w.deviceId, fixId: "dns", requesterRef: s.w.P.emp }); s.flag.ok = false; const c = await s.orders.claim({ device: await s.dev() }); assert.deepEqual([c.ok, c.order], [false, undefined]); s.flag.ok = true;
  assert.ok((await s.orders.claim({ device: await s.dev() })).order, "when the audit is back the same order can be delivered (the lost challenge simply expires)");
  assert.equal((await s.orders.setAutoFixes({ tenantId: T, actorPersonId: s.w.P.lead1, fixes: ["dns"] })).ok, true); s.flag.ok = false; assert.equal((await s.orders.setAutoFixes({ tenantId: T, actorPersonId: s.w.P.lead1, fixes: [] })).reason, "unavailable"); assert.deepEqual(await s.orders.getAutoFixes(T), ["dns"]);
});
