/* S3b: retention, erasure, export and the deletion ledger.
   - SYSTEM_LIMITS are the bounds the platform sets; a Company Admin (role lead) can customise a company's periods only inside them (out-of-range is REFUSED, never clamped silently).
   - Every deletion (retention sweep or erasure) writes a TOMBSTONE "tomb/<raw key>" first. Restore consults the ledger, so a backup can never bring deleted data back (backup.mjs).
   - Audit chain retention is NOT handled here (deleting from an append-only chain needs its own design: S6).
   Records of class "report" live under the company's scoped store at reports/<id> and carry { personId, deviceId, createdAt }. */
import crypto from "node:crypto";
import { scopedStore } from "../store/tenant-store.mjs";
import { restoreBackup } from "../store/backup.mjs";
const DAY = 86_400_000;
export const SYSTEM_LIMITS = Object.freeze({ reportDays: Object.freeze({ min: 7, max: 365, default: 90 }), backupDays: Object.freeze({ min: 7, max: 90, default: 35 }) });
export const TOMBSTONE_TTL_DAYS = SYSTEM_LIMITS.backupDays.max + 7; // a tombstone outlives every backup that could still contain the data
export const hashKey = (rawKey) => crypto.createHash("sha256").update(String(rawKey)).digest("hex");
export function createRetentionService({ store, persons, ownership = null, auditStrict, now = () => Date.now(), audit = () => {} } = {}) {
  if (!store || !persons || typeof auditStrict !== "function") throw new Error("store, persons and auditStrict required");
  const no = (reason, extra = {}) => ({ ok: false, reason, ...extra });
  const ev = (type, d) => { try { audit({ type, ts: now(), ...d }); } catch { /* never changes a decision */ } };
  const scoped = (t) => { try { return scopedStore(store, t); } catch { return null; } };
  const isLead = async (t, p) => { const x = await persons.getActive(p, t); return !!x && x.role === "lead"; };
  const strict = async (e) => { try { await auditStrict({ ts: now(), ...e }); return true; } catch { return false; } };
  async function tombstone(rawKey, reason) { await store.putIfNew("tomb/" + rawKey, { at: now(), reason, expiresAt: now() + TOMBSTONE_TTL_DAYS * DAY }); }
  async function remove(s, key, reason) { const e = await s.get(key); if (!e) return false; await tombstone(s.rawKey(key), reason); return s.deleteIfMatch(key, e.etag); } // tombstone BEFORE delete: a crash in between leaves data + tombstone (restore-safe), never a deleted record without one
  const svc = {
    async getPolicy(tenantId) { const s = scoped(tenantId); if (!s) return null; const e = await s.get("policy/retention"), v = (e && e.value) || {}; const pick = (k) => (Number.isInteger(v[k]) && v[k] >= SYSTEM_LIMITS[k].min && v[k] <= SYSTEM_LIMITS[k].max ? v[k] : SYSTEM_LIMITS[k].default); return { reportDays: pick("reportDays"), backupDays: pick("backupDays") }; },
    async setPolicy({ tenantId, actorPersonId, reportDays, backupDays }) {
      const s = scoped(tenantId); if (!s) return no("bad_request"); if (!(await isLead(tenantId, actorPersonId))) return no("forbidden");
      const cur = await svc.getPolicy(tenantId), next = { reportDays: reportDays === undefined ? cur.reportDays : reportDays, backupDays: backupDays === undefined ? cur.backupDays : backupDays };
      for (const k of ["reportDays", "backupDays"]) if (!Number.isInteger(next[k]) || next[k] < SYSTEM_LIMITS[k].min || next[k] > SYSTEM_LIMITS[k].max) return no("out_of_system_limits", { field: k, min: SYSTEM_LIMITS[k].min, max: SYSTEM_LIMITS[k].max });
      if (!(await strict({ type: "retention_policy_set", tenantId, actor: actorPersonId, ...next }))) return no("audit_unavailable");
      for (let i = 0; i < 20; i++) { const e = await s.get("policy/retention"); if (e ? await s.putIfMatch("policy/retention", { ...next, setBy: actorPersonId, setAt: now() }, e.etag) : await s.putIfNew("policy/retention", { ...next, setBy: actorPersonId, setAt: now() })) return { ok: true, policy: next }; } return no("contention");
    },
    /* Deletes reports older than the company's period. Audit first: without a durable audit nothing is deleted. */
    async sweep(tenantId) {
      const s = scoped(tenantId); if (!s) return no("bad_request"); const pol = await svc.getPolicy(tenantId), cutoff = now() - pol.reportDays * DAY;
      const old = (await s.list("reports/")).filter((e) => e.value && Number.isFinite(e.value.createdAt) && e.value.createdAt < cutoff), bad = (await s.list("reports/")).filter((e) => !e.value || !Number.isFinite(e.value.createdAt));
      if (!old.length) return { ok: true, deleted: 0, unparseable: bad.length };
      if (!(await strict({ type: "retention_sweep", tenantId, count: old.length, cutoff }))) return no("audit_unavailable");
      let deleted = 0; for (const e of old) if (await remove(s, e.key, "retention")) deleted++; ev("retention_swept", { tenantId, deleted }); return { ok: true, deleted, unparseable: bad.length };
    },
    async sweepAll(tenants) { const out = {}; for (const t of tenants) out[t] = await svc.sweep(t); return out; },
    /* Erasure of one person (a lead of the SAME company asks). Reports, the device binding and the person's personal fields go; the personId/role stay for the audit trail. */
    async eraseSubject({ tenantId, personId, actorPersonId, reason = "request" }) {
      const s = scoped(tenantId); if (!s) return no("bad_request"); if (!(await isLead(tenantId, actorPersonId))) return no("forbidden");
      const p = await persons.get(personId); if (!p || p.tenantId !== tenantId) return no("not_found"); if (p.status === "erased") return no("already_erased");
      if (!(await strict({ type: "person_erasure", tenantId, personId, actor: actorPersonId, reason: String(reason).slice(0, 60) }))) return no("audit_unavailable");
      const er = await persons.erase({ personId, actor: actorPersonId }); if (!er.ok) return er;
      await tombstone(er.personKey, "erasure"); await tombstone(er.identityKey, "erasure");
      let reports = 0, bindings = 0; for (const e of await s.list("reports/")) if (e.value && e.value.personId === personId && (await remove(s, e.key, "erasure"))) reports++;
      for (const e of await s.list("devbind/")) if (e.value && e.value.personId === personId && (await remove(s, e.key, "erasure"))) bindings++;
      ev("person_erasure_done", { tenantId, personId, reports, bindings }); return { ok: true, reports, bindings };
    },
    /* Export of one person's data: the person themself or a lead of the same company. */
    async exportSubject({ tenantId, personId, actorPersonId }) {
      const s = scoped(tenantId); if (!s) return no("bad_request"); const actor = await persons.getActive(actorPersonId, tenantId); if (!actor || (actor.personId !== personId && actor.role !== "lead")) return no("forbidden");
      const p = await persons.get(personId); if (!p || p.tenantId !== tenantId || p.status === "erased") return no("not_found");
      const { signingPublicKeyPem, ...person } = p; const reports = (await s.list("reports/")).filter((e) => e.value && e.value.personId === personId).map((e) => ({ id: e.key.slice(8), ...e.value }));
      const devices = (await s.list("devbind/")).filter((e) => e.value && e.value.personId === personId && !e.value.unbound).map((e) => e.value.deviceId);
      ev("subject_exported", { tenantId, personId, actor: actorPersonId }); return { ok: true, exportedAt: now(), person, devices, reports };
    },
    /* Restore with the deletion policy applied again: the ledger (live + bundle + an external copy) suppresses erased data, then a retention sweep removes what is past its period. */
    async restoreEnforced(bundle, { rawStore, secret, tenants = [], externalLedger = [] }) {
      const r = await restoreBackup(bundle, { store: rawStore, secret, now, ledger: [...(await svc.ledgerHashes()), ...externalLedger] }); if (r.reason && !["conflicts"].includes(r.reason)) return r;
      return { ...r, sweep: await svc.sweepAll(tenants) };
    },
    async ledgerHashes() { return (await store.list("tomb/")).map((e) => hashKey(e.key.slice(5))); },
    async purgeLedger() { let n = 0; for (const e of await store.list("tomb/")) if (e.value && e.value.expiresAt < now() && (await store.deleteIfMatch(e.key, e.etag))) n++; return n; },
  };
  return svc;
}
