/* S2 (BIZ-002): which employee owns which device. A case/report on a device is allowed only to its owner (employee) or to staff of the SAME company (technician/lead).
   Binding is made by a lead only, in the lead's own company, for an ACTIVE device and an ACTIVE person of that company; one owner per device; changing owner needs an explicit unbind.
   Every decision fails closed and returns one generic reason to the caller (the reason detail goes to the audit sink only). */
import { scopedStore } from "../store/tenant-store.mjs";
const DEV_RE = /^dv_[0-9a-f]{32}$/;
export function createOwnershipRegistry({ store, devices, persons, now = () => Date.now(), auditStrict, audit = () => {} } = {}) {
  if (!store || !devices || !persons || typeof auditStrict !== "function") throw new Error("store, devices, persons and auditStrict required");
  const ev = (type, d) => { try { audit({ type, ts: now(), ...d }); } catch { /* never changes a decision */ } };
  const no = (reason) => ({ ok: false, reason });
  const key = (deviceId) => "devbind/" + deviceId;
  async function lead(tenantId, actorPersonId) { const p = await persons.getActive(actorPersonId, tenantId); return p && p.role === "lead" ? p : null; }
  async function deviceOf(tenantId, deviceId) { if (!DEV_RE.test(deviceId || "")) return null; const d = await devices.getActive(deviceId); return d.ok && d.device.tenantId === tenantId ? d.device : null; }
  return {
    async bind({ tenantId, deviceId, personId, actorPersonId }) {
      let s; try { s = scopedStore(store, tenantId); } catch { return no("bad_request"); }
      if (!(await lead(tenantId, actorPersonId))) { ev("devbind_refused", { tenantId, reason: "actor_not_lead" }); return no("forbidden"); }
      const dev = await deviceOf(tenantId, deviceId); const per = await persons.getActive(personId, tenantId);
      if (!dev || !per) { ev("devbind_refused", { tenantId, reason: !dev ? "device_not_in_company" : "person_not_in_company" }); return no("not_found"); }
      if (per.role !== "employee") return no("owner_must_be_employee");
      try { await auditStrict({ type: "device_bound", ts: now(), tenantId, deviceId, personId, actor: actorPersonId }); } catch { return no("audit_unavailable"); }
      if (!(await s.putIfNew(key(deviceId), { deviceId, personId, boundBy: actorPersonId, boundAt: now() }))) { const cur = await s.get(key(deviceId)); return cur && cur.value.personId === personId ? { ok: true, created: false } : no("already_bound"); }
      return { ok: true, created: true };
    },
    async unbind({ tenantId, deviceId, actorPersonId }) {
      let s; try { s = scopedStore(store, tenantId); } catch { return no("bad_request"); }
      if (!(await lead(tenantId, actorPersonId))) return no("forbidden");
      if (!DEV_RE.test(deviceId || "")) return no("not_found");
      const e = await s.get(key(deviceId)); if (!e || e.value.unbound) return no("not_found");
      try { await auditStrict({ type: "device_unbound", ts: now(), tenantId, deviceId, personId: e.value.personId, actor: actorPersonId }); } catch { return no("audit_unavailable"); }
      return (await s.putIfMatch(key(deviceId), { ...e.value, unbound: true, unboundBy: actorPersonId, unboundAt: now() }, e.etag)) ? { ok: true } : no("contention");
    },
    async ownerOf(tenantId, deviceId) { let s; try { s = scopedStore(store, tenantId); } catch { return null; } if (!DEV_RE.test(deviceId || "")) return null; const e = await s.get(key(deviceId)); return e && !e.value.unbound ? e.value.personId : null; },
    /* The guard every case/report/approval path must call before touching a device. `subject` = the verified session (tenantId, personId, role). */
    async authorizeDevice({ subject, deviceId }) {
      const deny = (why) => { ev("device_access_refused", { tenantId: subject && subject.tenantId, personId: subject && subject.personId, deviceId: String(deviceId).slice(0, 40), reason: why }); return no("forbidden"); };
      if (!subject || typeof subject.tenantId !== "string") return deny("no_subject");
      const per = await persons.getActive(subject.personId, subject.tenantId); if (!per) return deny("person_inactive"); // role comes from the stored record, never from the caller
      const dev = await deviceOf(subject.tenantId, deviceId); if (!dev) return deny("device_not_in_company_or_inactive");
      if (per.role === "technician" || per.role === "lead") return { ok: true, via: per.role };
      if (per.role !== "employee") return deny("unknown_role");
      return (await this.ownerOf(subject.tenantId, deviceId)) === per.personId ? { ok: true, via: "owner" } : deny("not_owner");
    },
    async devicesOf(tenantId, personId) { let s; try { s = scopedStore(store, tenantId); } catch { return []; } return (await s.list("devbind/")).map((e) => e.value).filter((v) => v.personId === personId && !v.unbound).map((v) => v.deviceId); },
  };
}
