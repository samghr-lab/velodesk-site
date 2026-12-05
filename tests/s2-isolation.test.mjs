/* S2: employee<->device binding (BIZ-002) and per-company storage isolation. Evidence: [simulated] memory store, fake clock, no real Blobs/Entra/Windows. */
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createMemoryStore } from "../lib/store/cas-store.mjs";
import { scopedStore } from "../lib/store/tenant-store.mjs";
import { createPersonRegistry } from "../lib/authority/persons.mjs";
import { createCompanyRegistry, COMPANY_SCHEMA } from "../lib/authority/companies.mjs";
import { createAuditChain } from "../lib/authority/audit-chain.mjs";
import { createDeviceRegistry } from "../lib/identity/device.mjs";
import { createOwnershipRegistry } from "../lib/identity/device-ownership.mjs";
import { generateSigningKey, signBytes, canonicalJson, keyFingerprint } from "../lib/integrity/manifest.mjs";
import { newDeviceKey } from "../lib/integrity/signed-result.mjs";

const H = 3600_000, OWNER = generateSigningKey(), guid = () => crypto.randomUUID();
async function world({ auditOk = true } = {}) {
  const clock = { t: 1_800_000_000_000 }, now = () => clock.t, store = createMemoryStore(), chain = createAuditChain({ store, now }), events = [];
  const sink = (e) => { events.push(e); chain.sink(e); };
  const boot = createPersonRegistry({ store, now, audit: sink });
  const companies = createCompanyRegistry({ store, persons: boot, ownerPublicKeyPem: OWNER.publicKeyPem, now, audit: sink, auditStrict: (e) => chain.append(e) });
  const persons = createPersonRegistry({ store, now, audit: sink, companies }), devices = createDeviceRegistry({ store, now, audit: sink, companies });
  const own = createOwnershipRegistry({ store, devices, persons, now, audit: sink, auditStrict: async (e) => { if (!auditOk) throw new Error("down"); return chain.append(e); } });
  const company = async (tenantId) => { const r = { schema: COMPANY_SCHEMA, tenantId, name: tenantId, issuedAt: clock.t - 1000, notAfter: clock.t + 24 * H, ownerFingerprint: keyFingerprint(OWNER.publicKeyPem), firstLead: { entraObjectId: guid() } }; const c = await companies.create(r, signBytes(canonicalJson(r), OWNER.privateKeyPem)); assert.equal(c.ok, true); return { tenantId, lead: c.firstLeadPersonId }; };
  const person = async (tenantId, role) => (await persons.ensurePerson({ tenantId, entraObjectId: guid(), role, actor: "admin:setup" })).personId;
  const device = async (tenantId) => { const host = "pc-" + crypto.randomBytes(4).toString("hex"); await devices.addAllowList({ tenantId, hostnames: [host], actor: "admin:setup" }); const tok = (await devices.issueEnrollmentToken({ tenantId, deviceClass: "managed", actor: "admin:setup" })).token; const r = await devices.enroll({ token: tok, publicKeyPem: newDeviceKey().publicKeyPem, keyStorage: "tpm", hostname: host, osBuild: "26100" }); assert.equal(r.state, "active"); return r.deviceId; };
  const S = (tenantId, personId, role) => ({ tenantId, personId, role });
  return { clock, store, events, persons, devices, own, company, person, device, S, chain };
}

test("S2-01 BIZ-002: an employee reaches ONLY the device bound to them; another employee's device is refused (also when the caller lies about the role)", async () => {
  const w = await world(); const A = await w.company("acme-corp"); const e1 = await w.person("acme-corp", "employee"), e2 = await w.person("acme-corp", "employee");
  const d1 = await w.device("acme-corp"), d2 = await w.device("acme-corp");
  assert.equal((await w.own.bind({ tenantId: "acme-corp", deviceId: d1, personId: e1, actorPersonId: A.lead })).ok, true); assert.equal((await w.own.bind({ tenantId: "acme-corp", deviceId: d2, personId: e2, actorPersonId: A.lead })).ok, true);
  assert.equal((await w.own.authorizeDevice({ subject: w.S("acme-corp", e1, "employee"), deviceId: d1 })).ok, true, "own device");
  const x = await w.own.authorizeDevice({ subject: w.S("acme-corp", e1, "employee"), deviceId: d2 }); assert.equal(x.ok, false); assert.equal(x.reason, "forbidden");
  assert.equal((await w.own.authorizeDevice({ subject: w.S("acme-corp", e1, "lead"), deviceId: d2 })).ok, false, "a forged role in the caller's object changes nothing: the role comes from the stored record");
  assert.ok(w.events.some((e) => e.type === "device_access_refused" && e.reason === "not_owner"));
  const free = await w.device("acme-corp"); assert.equal((await w.own.authorizeDevice({ subject: w.S("acme-corp", e1, "employee"), deviceId: free })).ok, false, "an unbound device belongs to nobody");
  assert.equal((await w.own.authorizeDevice({ subject: w.S("acme-corp", e1, "employee"), deviceId: "dv_" + "0".repeat(32) })).ok, false, "unknown device");
  for (const bad of [undefined, null, "", "../x", 42]) assert.equal((await w.own.authorizeDevice({ subject: w.S("acme-corp", e1, "employee"), deviceId: bad })).ok, false);
});
test("S2-02 staff of the same company may reach its devices; staff of ANOTHER company may not; a revoked device and a disabled person are refused", async () => {
  const w = await world(); const A = await w.company("acme-corp"), B = await w.company("globex-inc"); const tech = await w.person("acme-corp", "technician"), emp = await w.person("acme-corp", "employee"), techB = await w.person("globex-inc", "technician");
  const d = await w.device("acme-corp"), dB = await w.device("globex-inc");
  assert.equal((await w.own.authorizeDevice({ subject: w.S("acme-corp", tech, "technician"), deviceId: d })).ok, true); assert.equal((await w.own.authorizeDevice({ subject: w.S("acme-corp", A.lead, "lead"), deviceId: d })).ok, true);
  assert.equal((await w.own.authorizeDevice({ subject: w.S("globex-inc", techB, "technician"), deviceId: d })).ok, false, "company B staff on company A's device");
  assert.equal((await w.own.authorizeDevice({ subject: w.S("acme-corp", tech, "technician"), deviceId: dB })).ok, false, "company A staff on company B's device");
  assert.equal((await w.own.authorizeDevice({ subject: w.S("globex-inc", tech, "technician"), deviceId: dB })).ok, false, "a person id presented under another tenant is not found there");
  await w.own.bind({ tenantId: "acme-corp", deviceId: d, personId: emp, actorPersonId: A.lead }); assert.equal((await w.own.authorizeDevice({ subject: w.S("acme-corp", emp, "employee"), deviceId: d })).ok, true);
  await w.devices.revoke({ deviceId: d, actor: "admin:setup", reason: "lost" }); assert.equal((await w.own.authorizeDevice({ subject: w.S("acme-corp", emp, "employee"), deviceId: d })).ok, false, "revoked device");
  const d3 = await w.device("acme-corp"); await w.own.bind({ tenantId: "acme-corp", deviceId: d3, personId: emp, actorPersonId: A.lead }); await w.persons.disable({ personId: emp, actor: "admin:setup", reason: "left" });
  assert.equal((await w.own.authorizeDevice({ subject: w.S("acme-corp", emp, "employee"), deviceId: d3 })).ok, false, "disabled person");
});
test("S2-03 binding rules: lead only, same company, active device, active EMPLOYEE, one owner, unbind to change, strict audit", async () => {
  const w = await world(); const A = await w.company("acme-corp"), B = await w.company("globex-inc"); const e1 = await w.person("acme-corp", "employee"), e2 = await w.person("acme-corp", "employee"), tech = await w.person("acme-corp", "technician"), eB = await w.person("globex-inc", "employee");
  const d = await w.device("acme-corp"), dB = await w.device("globex-inc"); const b = (o) => w.own.bind({ tenantId: "acme-corp", deviceId: d, personId: e1, actorPersonId: A.lead, ...o });
  assert.equal((await b({ actorPersonId: e1 })).reason, "forbidden", "an employee cannot bind (not even to themselves)"); assert.equal((await b({ actorPersonId: tech })).reason, "forbidden", "a technician cannot bind");
  assert.equal((await b({ actorPersonId: B.lead })).reason, "forbidden", "another company's lead cannot bind here"); assert.equal((await b({ deviceId: dB })).reason, "not_found", "device of another company");
  assert.equal((await b({ personId: eB })).reason, "not_found", "person of another company"); assert.equal((await b({ personId: tech })).reason, "owner_must_be_employee");
  assert.equal((await b({ tenantId: "../x" })).reason, "bad_request"); assert.equal(await w.own.ownerOf("acme-corp", d), null, "nothing was written by the refusals");
  assert.equal((await b()).created, true); assert.equal((await b()).created, false, "idempotent for the same owner"); assert.equal((await b({ personId: e2 })).reason, "already_bound", "no silent takeover");
  assert.equal((await w.own.unbind({ tenantId: "acme-corp", deviceId: d, actorPersonId: e1 })).reason, "forbidden"); assert.equal((await w.own.unbind({ tenantId: "acme-corp", deviceId: d, actorPersonId: A.lead })).ok, true); assert.equal(await w.own.ownerOf("acme-corp", d), null);
  assert.equal((await w.own.authorizeDevice({ subject: w.S("acme-corp", e1, "employee"), deviceId: d })).ok, false, "after unbind the old owner is out");
  assert.equal((await b({ personId: e2 })).reason, "already_bound", "the unbound record still occupies the slot (history is kept); a fresh bind needs a new device or an explicit reset");
  assert.ok(w.events.length > 0);
  const dead = await world({ auditOk: false }); const A2 = await dead.company("acme-corp"); const e = await dead.person("acme-corp", "employee"), dd = await dead.device("acme-corp");
  assert.equal((await dead.own.bind({ tenantId: "acme-corp", deviceId: dd, personId: e, actorPersonId: A2.lead })).reason, "audit_unavailable"); assert.equal(await dead.own.ownerOf("acme-corp", dd), null, "no durable audit, no binding");
});
test("S2-04 parallel binds of one device to different people: exactly one winner", async () => {
  const w = await world(); const A = await w.company("acme-corp"); const ps = await Promise.all(Array.from({ length: 8 }, () => w.person("acme-corp", "employee"))); const d = await w.device("acme-corp");
  const rs = await Promise.all(ps.map((p) => w.own.bind({ tenantId: "acme-corp", deviceId: d, personId: p, actorPersonId: A.lead }))); assert.equal(rs.filter((r) => r.ok && r.created).length, 1); assert.ok(ps.includes(await w.own.ownerOf("acme-corp", d)));
});
test("S2-05 scopedStore: a view of company A cannot see, write or enumerate company B; bad keys throw", async () => {
  const base = createMemoryStore(), a = scopedStore(base, "acme-corp"), b = scopedStore(base, "globex-inc");
  assert.equal(await a.putIfNew("k", { v: "A" }), true); assert.equal(await b.get("k"), null); assert.equal(await b.putIfNew("k", { v: "B" }), true); assert.equal((await a.get("k")).value.v, "A");
  assert.equal(await b.putIfMatch("k", { v: "x" }, (await a.get("k")).etag), false, "an etag from the other company does not open the other company's record"); assert.deepEqual((await a.list("")).map((e) => e.key), ["k"]);
  for (const bad of ["", "../globex-inc/k", "a//b", "/abs", "a/../b", undefined, 5]) { await assert.rejects(() => a.get(bad), /bad_key/, String(bad)); }
  await assert.rejects(() => a.list("../"), /bad_key/); for (const t of ["", "a", "../x", "x/y", undefined]) assert.throws(() => scopedStore(base, t));
  assert.ok((await base.list("t/")).every((e) => /^t\/(acme-corp|globex-inc)\//.test(e.key)));
});
test("S2-06 randomized isolation: 300 random operations across two companies never leak a record, a binding or an authorization", async () => {
  const w = await world(); const T = ["acme-corp", "globex-inc"], L = {}, E = {}, D = {}; for (const t of T) { L[t] = (await w.company(t)).lead; E[t] = [await w.person(t, "employee"), await w.person(t, "employee")]; D[t] = [await w.device(t), await w.device(t)]; }
  let seed = 12345; const rnd = (n) => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return (seed >> 8) % n; };
  const expected = new Map(); // "tenant|device" -> person
  for (let i = 0; i < 300; i++) {
    const t = T[rnd(2)], o = T[rnd(2)], di = rnd(2), ei = rnd(2), op = rnd(3);
    if (op === 0) { const r = await w.own.bind({ tenantId: t, deviceId: D[o][di], personId: E[t][ei], actorPersonId: L[t] }); if (o !== t) assert.equal(r.ok, false, "cross-company bind accepted"); else if (r.ok && r.created) expected.set(t + "|" + D[o][di], E[t][ei]); }
    else if (op === 1) { const r = await w.own.authorizeDevice({ subject: w.S(t, E[t][ei], "employee"), deviceId: D[o][di] }); const should = o === t && expected.get(t + "|" + D[o][di]) === E[t][ei]; assert.equal(r.ok, should, `authorize ${t} ${o} ${di} ${ei}`); }
    else { const r = await w.own.authorizeDevice({ subject: w.S(o, E[t][ei], "employee"), deviceId: D[o][di] }); if (o !== t) assert.equal(r.ok, false, "person from another company authorized"); }
  }
  for (const t of T) for (const d of D[t]) assert.equal(await w.own.ownerOf(t, d), expected.get(t + "|" + d) || null); for (const [a, b] of [[T[0], T[1]], [T[1], T[0]]]) for (const d of D[b]) assert.equal(await w.own.ownerOf(a, d), null, "binding of " + b + " visible from " + a);
  assert.ok(expected.size >= 2, "non-vacuity: the random run created real bindings");
});
