/* Read models for the pages under /app (owner order P4). GET only; identity from the session.
     /api/app/status          anyone: simulation flag; signed in: who, role, CSRF token, whether screenshots are accepted
     /api/app/devices         staff of the company: devices, owner, last_seen
     /api/app/people          lead (own company) or platform owner (?tenantId=)
     /api/app/companies       platform owner
     /api/app/policy-catalog  staff: every card and ticket type with the modes the platform floor allows and why the others are locked */
import { json, routeOf, authorized, STAFF } from "./http-util.mjs";
import { cookieValue } from "./auth-local.mjs";
import { scopedStore } from "../store/tenant-store.mjs";
import { AI_MODES } from "../business/ai-hybrid.mjs";
import { MODES } from "../business/policy-matrix.mjs";
import { floorViolations } from "../business/policy-floor.mjs";
import { POOL } from "../business/pool-index.mjs";
import { WAVE1_CARDS, ACTION_TO_CARD } from "../business/wave1-cards.mjs";
import { agentApproval } from "../business/fix-registry.mjs";

export function policyCatalog({ trees, matrix }) {
  const ctx = { cards: WAVE1_CARDS, actionToCard: ACTION_TO_CARD, leafActions: (t, id) => trees[t]?.leaves.find((l) => l.id === id)?.actions || null };
  const row = (key, label, extra) => {
    const locked = {};
    for (const mode of MODES) { const bad = floorViolations({ version: 1, default: "APPROVAL_L2", entries: { [key]: mode } }, ctx); if (bad.length) locked[mode] = bad[0].slice(key.length + 1); }
    return { key, label, mode: matrix.entries[key] || null, allowed: MODES.filter((m) => !locked[m]), locked, ...extra };
  };
  return [
    ...Object.keys(WAVE1_CARDS).map((id) => { const c = WAVE1_CARDS[id], cl = agentApproval(id); return row("fix:" + id, id, { group: "card", scope: c.impactScope, sensitivity: c.sensitivity, windowsProof: c.proofLevel === "verified_windows", ownerConfirmed: cl?.allowed === true }); }),
    ...POOL.map((t) => row("type:" + t.n, t.title, { group: "type", path: t.path })),
  ];
}

export function createAppApi({ auditEntries = async () => [], entitled = async () => true, sessions, authorize, persons, accounts, devices, store, ownership, companiesList, policy, trees, settings, simulation, ownerPersonIds, seenOf } = {}) {
  const owners = new Set(ownerPersonIds);
  async function imageEnabled() { try { return (await settings.get()).mode === AI_MODES.ENTERPRISE; } catch { return false; } }
  /* the agent reports only NEW problems ("detected") and self-heal results; it never reports that a problem went away. So this is "last detected at", not a live state. */
  async function watchOf(tenantId, deviceId) {
    const e = await scopedStore(store, tenantId).get("watch/" + deviceId), out = {};
    for (const it of e ? e.value.items : []) out[it.kind] = { at: it.at, result: it.result };
    return out;
  }
  const SHOWN = new Set(["desk_approval", "remote_session", "policy_changed", "person_created", "person_disabled", "person_role_changed", "device_approved", "device_revoked", "account_invited", "account_activated", "step_up_ok", "signup_accepted", "subscription_changed", "ai_settings_changed"]);
  async function people(tenantId) {
    const out = [];
    for (const e of await store.list("person/")) { const p = e.value; if (p.tenantId === tenantId && p.status === "active") out.push({ personId: p.personId, name: p.displayName, role: p.role, account: await accounts.loginOf(p.personId) }); }
    return out;
  }
  return async function handle(req = {}) {
    const route = routeOf(req.path);
    if (req.method !== "GET") return json(405, { error: "method_not_allowed" });
    try {
      if (route === "/api/app/status") {
        const v = await sessions.verify(cookieValue(req.headers)), p = v.ok ? await persons.getActive(v.session.personId, v.session.tenantId) : null;
        if (!p) return json(200, { simulation, user: null });
        return json(200, { simulation, blocked: !(await entitled(p.tenantId)), csrf: v.session.csrf, imageEnabled: await imageEnabled(), user: { personId: p.personId, tenantId: p.tenantId, role: p.role, name: p.displayName, owner: owners.has(p.personId) } });
      }
      const a = await authorized(authorize, req); if (!a) return json(401, { error: "unauthorized" });
      const staff = STAFF.includes(a.actor), owner = owners.has(a.personId);
      if (route === "/api/app/companies") return owner ? json(200, { companies: await companiesList() }) : json(403, { error: "platform_owner_only" });
      if (route === "/api/app/people") {
        const tenantId = req.query?.tenantId || a.tenantId;
        if (!owner && (a.actor !== "it_approver" || tenantId !== a.tenantId)) return json(403, { error: "forbidden" });
        return json(200, { people: await people(tenantId) });
      }
      if (!staff) return json(403, { error: "forbidden" });
      if (route === "/api/app/devices") {
        const names = new Map((await people(a.tenantId)).map((p) => [p.personId, p.name])), out = [];
        for (const e of await store.list("dev/")) { const d = e.value; if (d.tenantId !== a.tenantId) continue; const who = await ownership.ownerOf(a.tenantId, d.deviceId); out.push({ deviceId: d.deviceId, hostname: d.hostname, state: d.state, deviceClass: d.class, ownerPersonId: who, ownerName: who ? names.get(who) || null : null, lastSeen: await seenOf(a.tenantId, d.deviceId), watch: await watchOf(a.tenantId, d.deviceId) }); }
        return json(200, { devices: out });
      }
      if (route === "/api/app/permissions") {
        if (a.actor !== "it_approver") return json(403, { error: "lead_only" });
        const cur = await policy.read(a.tenantId), log = (await auditEntries()).filter((x) => x.tenantId === a.tenantId && SHOWN.has(x.type)).slice(-100).reverse()
          .map((x) => ({ seq: x.seq, ts: x.ts, type: x.type, actor: x.data?.actor || x.data?.approver || x.data?.by || null, fixId: x.data?.fixId || null, ticketId: x.data?.ticketId || null, personId: x.data?.personId || null }));
        return json(200, { people: await people(a.tenantId), policy: { default: cur.matrix.default, entries: cur.matrix.entries, revision: cur.revision }, audit: log });
      }
      if (route === "/api/app/policy-catalog") { const cur = await policy.read(a.tenantId); return json(200, { revision: cur.revision, matrix: cur.matrix, rows: policyCatalog({ trees, matrix: cur.matrix }), canEdit: a.actor === "it_approver" }); }
      return json(404, { error: "not_found" });
    } catch { return json(500, { error: "internal_error" }); }
  };
}
