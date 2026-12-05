/* S3b: retention (company-customisable inside system limits), erasure, export, deletion ledger, expiring backups that cannot resurrect deleted data. Evidence: [simulated] memory store + fake clock. */
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createMemoryStore } from "../lib/store/cas-store.mjs";
import { createEncryptedStore } from "../lib/store/encrypted-store.mjs";
import { scopedStore } from "../lib/store/tenant-store.mjs";
import { createPersonRegistry } from "../lib/authority/persons.mjs";
import { createCompanyRegistry, COMPANY_SCHEMA } from "../lib/authority/companies.mjs";
import { createAuditChain } from "../lib/authority/audit-chain.mjs";
import { createDeviceRegistry } from "../lib/identity/device.mjs";
import { createOwnershipRegistry } from "../lib/identity/device-ownership.mjs";
import { createRetentionService, SYSTEM_LIMITS, hashKey } from "../lib/privacy/retention.mjs";
import { exportBackup, restoreBackup } from "../lib/store/backup.mjs";
import { generateSigningKey, signBytes, canonicalJson, keyFingerprint } from "../lib/integrity/manifest.mjs";
import { newDeviceKey } from "../lib/integrity/signed-result.mjs";

const DAY = 86_400_000, OWNER = generateSigningKey(), guid = () => crypto.randomUUID();
async function world({ auditOk = true } = {}) {
  const clock = { t: 1_800_000_000_000 }, now = () => clock.t, raw = createMemoryStore(), keys = { k1: crypto.randomBytes(32) }, store = createEncryptedStore({ store: raw, keys, current: "k1" });
  const chain = createAuditChain({ store, now }), events = [], sink = (e) => { events.push(e); chain.sink(e); }, flag = { ok: auditOk };
  const boot = createPersonRegistry({ store, now, audit: sink });
  const companies = createCompanyRegistry({ store, persons: boot, ownerPublicKeyPem: OWNER.publicKeyPem, now, audit: sink, auditStrict: (e) => chain.append(e) });
  const persons = createPersonRegistry({ store, now, audit: sink, companies }), devices = createDeviceRegistry({ store, now, audit: sink, companies });
  const auditStrict = async (e) => { if (!flag.ok) throw new Error("down"); return chain.append(e); };
  const own = createOwnershipRegistry({ store, devices, persons, now, audit: sink, auditStrict }), ret = createRetentionService({ store, persons, ownership: own, auditStrict, now, audit: sink });
  const company = async (tenantId) => { const r = { schema: COMPANY_SCHEMA, tenantId, name: tenantId, issuedAt: clock.t - 1000, notAfter: clock.t + 24 * 3600_000, ownerFingerprint: keyFingerprint(OWNER.publicKeyPem), firstLead: { entraObjectId: guid() } }; const c = await companies.create(r, signBytes(canonicalJson(r), OWNER.privateKeyPem)); assert.equal(c.ok, true); return { tenantId, lead: c.firstLeadPersonId }; };
  const person = async (t, role = "employee", name = "Person " + crypto.randomBytes(2).toString("hex")) => { const oid = guid(); const r = await persons.ensurePerson({ tenantId: t, entraObjectId: oid, role, displayName: name, actor: "admin:setup" }); return { id: r.personId, oid, name }; };
  const device = async (t) => { const h = "pc-" + crypto.randomBytes(4).toString("hex"); await devices.addAllowList({ tenantId: t, hostnames: [h], actor: "admin:setup" }); const tok = (await devices.issueEnrollmentToken({ tenantId: t, deviceClass: "managed", actor: "admin:setup" })).token; return (await devices.enroll({ token: tok, publicKeyPem: newDeviceKey().publicKeyPem, keyStorage: "tpm", hostname: h, osBuild: "1" })).deviceId; };
  const report = async (t, personId, ageDays, id = "rp_" + crypto.randomBytes(6).toString("hex")) => { await scopedStore(store, t).putIfNew("reports/" + id, { personId, deviceId: "dv_" + "1".repeat(32), createdAt: clock.t - ageDays * DAY, summary: "printer broken" }); return id; };
  return { clock, raw, keys, store, events, flag, persons, own, ret, company, person, device, report, chain, boot };
}
const reportIds = async (w, t) => (await scopedStore(w.store, t).list("reports/")).map((e) => e.key.slice(8)).sort();

test("S3b-01 policy: defaults; a Company Admin (lead) customises INSIDE system limits; out-of-range is refused (not clamped); employees/technicians/other companies cannot; audit is mandatory", async () => {
  const w = await world(); const A = await w.company("acme-corp"), B = await w.company("globex-inc"); const emp = await w.person("acme-corp"), tech = await w.person("acme-corp", "technician");
  assert.deepEqual(await w.ret.getPolicy("acme-corp"), { reportDays: 90, backupDays: 35 });
  assert.equal((await w.ret.setPolicy({ tenantId: "acme-corp", actorPersonId: A.lead, reportDays: 30 })).ok, true); assert.deepEqual(await w.ret.getPolicy("acme-corp"), { reportDays: 30, backupDays: 35 }); assert.equal((await w.ret.getPolicy("globex-inc")).reportDays, 90, "another company is unaffected");
  for (const v of [6, 366, 0, -1, 30.5, "30", NaN, null]) { const r = await w.ret.setPolicy({ tenantId: "acme-corp", actorPersonId: A.lead, reportDays: v }); assert.equal(r.reason, "out_of_system_limits", String(v)); }
  assert.equal((await w.ret.setPolicy({ tenantId: "acme-corp", actorPersonId: A.lead, backupDays: 91 })).reason, "out_of_system_limits"); assert.equal((await w.ret.setPolicy({ tenantId: "acme-corp", actorPersonId: A.lead, backupDays: 7, reportDays: 365 })).ok, true);
  for (const who of [emp.id, tech.id, B.lead, "pr_" + "0".repeat(32)]) assert.equal((await w.ret.setPolicy({ tenantId: "acme-corp", actorPersonId: who, reportDays: 10 })).reason, "forbidden");
  assert.deepEqual(await w.ret.getPolicy("acme-corp"), { reportDays: 365, backupDays: 7 }, "refusals changed nothing");
  w.flag.ok = false; assert.equal((await w.ret.setPolicy({ tenantId: "acme-corp", actorPersonId: A.lead, reportDays: 20 })).reason, "audit_unavailable"); assert.equal((await w.ret.getPolicy("acme-corp")).reportDays, 365);
  const s = scopedStore(w.store, "acme-corp"), e = await s.get("policy/retention"); await s.putIfMatch("policy/retention", { ...e.value, reportDays: 99999 }, e.etag); assert.equal((await w.ret.getPolicy("acme-corp")).reportDays, 90, "a corrupted stored value falls back to the system default, never beyond the limits");
  assert.deepEqual(SYSTEM_LIMITS.reportDays.default, 90);
});
test("S3b-02 sweep: deletes only reports past the company's period, boundary exact, each deletion leaves a tombstone, other company untouched, fail-closed without audit", async () => {
  const w = await world(); const A = await w.company("acme-corp"); await w.company("globex-inc"); const p = await w.person("acme-corp"), q = await w.person("globex-inc");
  const old = await w.report("acme-corp", p.id, 91), edge = await w.report("acme-corp", p.id, 90), fresh = await w.report("acme-corp", p.id, 1), otherOld = await w.report("globex-inc", q.id, 200);
  w.flag.ok = false; assert.equal((await w.ret.sweep("acme-corp")).reason, "audit_unavailable"); assert.equal((await reportIds(w, "acme-corp")).length, 3, "no durable audit, no deletion"); w.flag.ok = true;
  assert.deepEqual(await w.ret.sweep("acme-corp"), { ok: true, deleted: 1, unparseable: 0 }); assert.deepEqual(await reportIds(w, "acme-corp"), [edge, fresh].sort(), "exactly-90-days is kept");
  assert.equal((await reportIds(w, "globex-inc"))[0], otherOld, "another company's data is not touched by this company's sweep");
  assert.ok(await w.store.get("tomb/t/acme-corp/reports/" + old), "tombstone written");
  await w.ret.setPolicy({ tenantId: "acme-corp", actorPersonId: A.lead, reportDays: 7 }); await w.report("acme-corp", p.id, 8); assert.equal((await w.ret.sweep("acme-corp")).deleted, 2, "a shorter customised period applies on the next sweep");
  await scopedStore(w.store, "acme-corp").putIfNew("reports/rp_bad", { personId: p.id }); assert.equal((await w.ret.sweep("acme-corp")).unparseable, 1, "records without a date are reported, never silently kept or deleted");
});
test("S3b-03 erasure: only a lead of the same company; reports + binding + personal fields removed, others untouched, login and session die, same identity cannot come back as that person", async () => {
  const w = await world(); const A = await w.company("acme-corp"), B = await w.company("globex-inc"); const p = await w.person("acme-corp", "employee", "Sensitive Name"), o = await w.person("acme-corp"), dev = await w.device("acme-corp");
  await w.own.bind({ tenantId: "acme-corp", deviceId: dev, personId: p.id, actorPersonId: A.lead }); const r1 = await w.report("acme-corp", p.id, 1), r2 = await w.report("acme-corp", p.id, 2), ro = await w.report("acme-corp", o.id, 1);
  for (const who of [p.id, o.id, B.lead]) assert.equal((await w.ret.eraseSubject({ tenantId: "acme-corp", personId: p.id, actorPersonId: who })).reason, "forbidden"); assert.equal((await w.ret.eraseSubject({ tenantId: "globex-inc", personId: p.id, actorPersonId: B.lead })).reason, "not_found", "a lead cannot erase a person of another company");
  w.flag.ok = false; assert.equal((await w.ret.eraseSubject({ tenantId: "acme-corp", personId: p.id, actorPersonId: A.lead })).reason, "audit_unavailable"); assert.equal((await w.persons.get(p.id)).displayName, "Sensitive Name"); w.flag.ok = true;
  assert.deepEqual(await w.ret.eraseSubject({ tenantId: "acme-corp", personId: p.id, actorPersonId: A.lead }), { ok: true, reports: 2, bindings: 1 });
  const rec = await w.persons.get(p.id); assert.deepEqual([rec.status, rec.displayName, rec.entraObjectId, rec.role], ["erased", "", null, "employee"]); assert.ok(!JSON.stringify(await w.store.list("")).includes("Sensitive Name"), "the name is nowhere in the store");
  assert.deepEqual(await reportIds(w, "acme-corp"), [ro]); assert.equal(await w.own.ownerOf("acme-corp", dev), null); assert.equal(await w.persons.findByEntra("acme-corp", p.oid), null); assert.equal(await w.persons.getActive(p.id, "acme-corp"), null, "the session of an erased person is dead");
  assert.equal((await w.persons.getActive(o.id, "acme-corp")).status, "active"); assert.equal((await w.ret.eraseSubject({ tenantId: "acme-corp", personId: p.id, actorPersonId: A.lead })).reason, "already_erased");
  assert.equal((await w.ret.eraseSubject({ tenantId: "acme-corp", personId: A.lead, actorPersonId: A.lead })).ok, false, "the last lead cannot be erased"); assert.ok(r1 && r2);
});
test("S3b-04 export: the person themself or a lead of the same company; nobody else; only that person's data", async () => {
  const w = await world(); const A = await w.company("acme-corp"), B = await w.company("globex-inc"); const p = await w.person("acme-corp"), o = await w.person("acme-corp"), dev = await w.device("acme-corp"); await w.own.bind({ tenantId: "acme-corp", deviceId: dev, personId: p.id, actorPersonId: A.lead });
  const mine = await w.report("acme-corp", p.id, 1); await w.report("acme-corp", o.id, 1);
  for (const who of [p.id, A.lead]) { const x = await w.ret.exportSubject({ tenantId: "acme-corp", personId: p.id, actorPersonId: who }); assert.equal(x.ok, true); assert.deepEqual(x.reports.map((r) => r.id), [mine]); assert.deepEqual(x.devices, [dev]); assert.equal(x.person.personId, p.id); assert.ok(!("signingPublicKeyPem" in x.person)); }
  for (const who of [o.id, B.lead]) assert.equal((await w.ret.exportSubject({ tenantId: "acme-corp", personId: p.id, actorPersonId: who })).reason, "forbidden"); assert.equal((await w.ret.exportSubject({ tenantId: "globex-inc", personId: p.id, actorPersonId: B.lead })).reason, "not_found");
});
test("S3b-05 backups EXPIRE: bounded 7..90 days, expiry is MAC-protected, expired / future-dated / stretched bundles are refused before any write", async () => {
  const w = await world(); await w.company("acme-corp"); const S = crypto.randomBytes(32), t0 = w.clock.t; const b = await exportBackup({ store: w.raw, secret: S, now: () => t0, retentionDays: 35 });
  assert.equal(b.expiresAt - b.createdAt, 35 * DAY); for (const d of [6, 91, 0, 1.5, "35"]) await assert.rejects(() => exportBackup({ store: w.raw, secret: S, retentionDays: d }), /retention_out_of_system_limits/);
  const into = async (bundle, now) => { const t = createMemoryStore(), r = await restoreBackup(bundle, { store: t, secret: S, now: () => now }); return { r, size: t._size() }; };
  assert.equal((await into(b, t0 + 34 * DAY)).r.ok, true); const e = await into(b, t0 + 35 * DAY); assert.equal(e.r.reason, "backup_expired"); assert.equal(e.size, 0);
  assert.equal((await into({ ...b, expiresAt: b.expiresAt + 60 * DAY }, t0 + 40 * DAY)).r.reason, "bad_mac", "stretching the lifetime beyond 90 days needs the backup secret"); assert.equal((await into({ ...b, expiresAt: b.expiresAt + 10 * DAY }, t0 + 40 * DAY)).r.reason, "bad_mac", "stretching inside 90 days breaks the MAC");
  assert.equal((await into(b, t0 - 10 * 60_000)).r.reason, "from_the_future"); assert.equal((await into({ ...b, tombstones: ["0".repeat(64)] }, t0 + DAY)).r.reason, "bad_mac", "the tombstone list is MAC-covered: it cannot be emptied or extended");
});
test("S3b-06 RESTORE DOES NOT RESURRECT: erased person, swept reports and a company's data deleted after the backup stay deleted — into the live store, into an empty store with an external ledger copy, and after retention is re-applied", async () => {
  const w = await world(); const A = await w.company("acme-corp"); const p = await w.person("acme-corp", "employee", "Erase Me"), keep = await w.person("acme-corp"); const rp = await w.report("acme-corp", p.id, 1), rk = await w.report("acme-corp", keep.id, 1), expiring = await w.report("acme-corp", keep.id, 80);
  const S = crypto.randomBytes(32), snap = await exportBackup({ store: w.raw, secret: S, now: () => w.clock.t, ledger: await w.ret.ledgerHashes() });
  await w.ret.eraseSubject({ tenantId: "acme-corp", personId: p.id, actorPersonId: A.lead }); const external = await w.ret.ledgerHashes(); assert.ok(external.length >= 3);
  // (a) restore into the SAME live store: erased records are suppressed
  const a = await w.ret.restoreEnforced(snap, { rawStore: w.raw, secret: S, tenants: ["acme-corp"] }); assert.ok(a.suppressed >= 2, JSON.stringify(a)); assert.ok(!(await reportIds(w, "acme-corp")).includes(rp), "erased report did not come back"); assert.equal(await w.persons.findByEntra("acme-corp", p.oid), null); assert.equal((await w.persons.get(p.id)).displayName, "");
  assert.ok((await reportIds(w, "acme-corp")).includes(rk), "non-vacuity: records that were not erased are intact");
  // (b) DISASTER RECOVERY: empty store + only the EXTERNAL ledger copy
  const fresh = createMemoryStore(), svc2 = createRetentionService({ store: createEncryptedStore({ store: fresh, keys: w.keys, current: "k1" }), persons: w.persons, auditStrict: async () => {}, now: () => w.clock.t }); const b = await svc2.restoreEnforced(snap, { rawStore: fresh, secret: S, tenants: ["acme-corp"], externalLedger: external });
  const enc2 = createEncryptedStore({ store: fresh, keys: w.keys, current: "k1" }); assert.equal(await enc2.get("person/" + p.id), null, "erased person not resurrected from an OLD backup"); assert.equal((await enc2.get("t/acme-corp/reports/" + rk)).value.personId, keep.id); assert.equal(await enc2.get("t/acme-corp/reports/" + rp), null);
  // (c) retention is re-applied after a restore: time passes, the old backup (not yet expired) holds a record that is now past its period
  w.clock.t += 15 * DAY; const c = createMemoryStore(); const svc3 = createRetentionService({ store: createEncryptedStore({ store: c, keys: w.keys, current: "k1" }), persons: w.persons, auditStrict: async () => {}, now: () => w.clock.t }); const rr = await svc3.restoreEnforced(snap, { rawStore: c, secret: S, tenants: ["acme-corp"], externalLedger: external });
  const enc3 = createEncryptedStore({ store: c, keys: w.keys, current: "k1" }); assert.equal(await enc3.get("t/acme-corp/reports/" + expiring), null, "a record past its retention period is removed right after the restore"); assert.ok(await enc3.get("t/acme-corp/reports/" + rk), "a record inside its period stays"); assert.equal(rr.sweep["acme-corp"].deleted, 1);
});
test("S3b-07 KNOWN LIMIT: with NO ledger (live ledger lost AND no external copy) an old, unexpired backup can bring erased data back; the only bound is backup expiry (<=90 days). Operators must keep the ledger copy.", async () => {
  const w = await world(); const A = await w.company("acme-corp"); const p = await w.person("acme-corp"), rp = await w.report("acme-corp", p.id, 1); const S = crypto.randomBytes(32), snap = await exportBackup({ store: w.raw, secret: S, now: () => w.clock.t });
  await w.ret.eraseSubject({ tenantId: "acme-corp", personId: p.id, actorPersonId: A.lead }); const fresh = createMemoryStore(); const r = await restoreBackup(snap, { store: fresh, secret: S, now: () => w.clock.t });
  assert.equal(r.ok, true); assert.ok(await createEncryptedStore({ store: fresh, keys: w.keys, current: "k1" }).get("t/acme-corp/reports/" + rp), "resurrected: documented limit, not solved");
});
test("S3b-08 ledger hygiene: tombstones outlive every possible backup (90+7 days) and are purged afterwards; hashes only", async () => {
  const w = await world(); const A = await w.company("acme-corp"); const p = await w.person("acme-corp"); await w.report("acme-corp", p.id, 100); await w.ret.sweep("acme-corp"); const h = await w.ret.ledgerHashes(); assert.equal(h.length, 1); assert.match(h[0], /^[0-9a-f]{64}$/);
  assert.equal(await w.ret.purgeLedger(), 0); w.clock.t += 96 * DAY; assert.equal(await w.ret.purgeLedger(), 0, "still inside the longest backup lifetime + margin"); w.clock.t += 2 * DAY; assert.equal(await w.ret.purgeLedger(), 1); assert.deepEqual(await w.ret.ledgerHashes(), []); assert.ok(A && hashKey("x").length === 64);
});
