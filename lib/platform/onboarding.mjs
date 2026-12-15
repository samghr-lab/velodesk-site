/* POST /api/onboarding (owner order P3b): one route, fixed steps. Nothing here creates trust by itself:
     company         platform owner; the OWNER-SIGNED company record (lib/authority/companies.mjs verifies the signature; this route holds no key)
     employee        platform owner or the company's lead; role employee | technician (a lead comes only from the signed record)
     device_token    the company's lead; one-use enrollment token for one device (returned once, never stored in clear)
     device_mapping  the company's lead; UserDeviceMapping (lib/identity/device-ownership.mjs)
     invite          platform owner or the company's lead; a new activation code for a person (accounts.mjs)
   With `signRecord` (composition root holding the owner key) the company step may take {tenantId, name, leadName, leadLogin} instead of a signed record; it then needs a recent MFA step-up.
   With `accounts`, company and employee steps also return the one-time activation code. */
import { json, parseBody, routeOf, authorized, isPlain } from "./http-util.mjs";

const FIELDS = { company: ["record", "signature", "tenantId", "name", "leadName", "leadLogin"], employee: ["tenantId", "entraObjectId", "role", "displayName", "login"], device_token: ["deviceClass", "hostname"], device_mapping: ["deviceId", "personId"], invite: ["tenantId", "personId", "login"] };
export function createOnboardingApi({ companies, persons, devices, ownership, authorize, ownerPersonIds = [], accounts = null, signRecord = null, stepUp = async () => false, platformKey = null } = {}) {
  for (const [k, v] of Object.entries({ companies, persons, devices, ownership, authorize })) if (!v) throw new Error(k + " required");
  const owners = new Set(ownerPersonIds);
  return async function handle(req = {}) {
    if (routeOf(req.path) !== "/api/onboarding") return json(404, { error: "not_found" });
    const a = await authorized(authorize, req); if (!a) return json(401, { error: "unauthorized" });
    if (req.method !== "POST") return json(405, { error: "method_not_allowed" });
    const isOwner = owners.has(a.personId), isLead = a.actor === "it_approver";
    if (!isOwner && !isLead) return json(403, { error: "forbidden" });
    const b = parseBody(req.body);
    if (!b || !Object.prototype.hasOwnProperty.call(FIELDS, b.step) || !Object.keys(b).every((k) => k === "step" || FIELDS[b.step].includes(k))) return json(400, { error: "bad_request" });
    const done = (r, body) => (r.ok ? json(201, { ok: true, ...body }) : json(r.reason === "forbidden" ? 403 : r.reason === "not_found" ? 404 : 422, { ok: false, error: r.reason }));
    try {
      const invite = async (tenantId, personId, login) => (accounts && login !== undefined ? accounts.invite({ tenantId, personId, login, actor: a.personId }) : null);
      const activation = (r) => (r ? (r.ok ? { activationCode: r.activationCode, login: r.login } : { inviteError: r.reason }) : {});
      if (b.step === "company") {
        if (!isOwner) return json(403, { error: "platform_owner_only" });
        let record = b.record, signature = b.signature;
        if (record === undefined && signRecord) {
          if ((await stepUp(a)) !== true) return json(403, { error: "mfa_required" });
          if (![b.tenantId, b.name, b.leadName, b.leadLogin].every((v) => typeof v === "string" && v)) return json(400, { error: "bad_request" });
          ({ record, signature } = signRecord({ tenantId: b.tenantId, name: b.name, leadName: b.leadName }));
        }
        if (!isPlain(record) || typeof signature !== "string") return json(400, { error: "bad_request" });
        const r = await companies.create(record, signature);
        const inv = r.ok && r.created ? await invite(r.tenantId, r.firstLeadPersonId, b.leadLogin) : null;
        return done(r, { tenantId: r.tenantId, firstLeadPersonId: r.firstLeadPersonId, created: r.created, ...activation(inv) });
      }
      if (b.step === "employee" || b.step === "invite") {
        const tenantId = b.tenantId === undefined ? a.tenantId : b.tenantId;
        if (tenantId !== a.tenantId && !isOwner) return json(403, { error: "other_company" });
        if (b.step === "invite") {
          const p = await persons.getActive(b.personId, tenantId); if (!p) return json(404, { ok: false, error: "not_found" });
          if (p.role === "lead" && !isOwner) return json(403, { error: "forbidden" }); // a lead cannot take over another lead's sign-in
          if (owners.has(p.personId)) return json(403, { error: "forbidden" });
          const r = await invite(tenantId, p.personId, b.login); return r ? done(r, activation(r)) : json(501, { error: "not_configured" });
        }
        if (!["employee", "technician"].includes(b.role)) return json(422, { ok: false, error: "bad_role" });
        const r = await persons.ensurePerson({ tenantId, entraObjectId: b.entraObjectId || globalThis.crypto.randomUUID(), role: b.role, displayName: typeof b.displayName === "string" ? b.displayName : "", actor: a.personId });
        const inv = r.ok && r.created ? await invite(tenantId, r.personId, b.login) : null;
        return done(r, { personId: r.personId, created: r.created, ...activation(inv) });
      }
      if (!isLead) return json(403, { error: "lead_only" }); // the owner alone does not reach into a company's devices
      if (b.step === "device_token") {
        const deviceClass = b.deviceClass || "managed";
        if (b.hostname !== undefined && deviceClass === "managed") { const l = await devices.addAllowList({ tenantId: a.tenantId, hostnames: [b.hostname], actor: a.personId }); if (!l.ok) return done(l, {}); }
        const r = await devices.issueEnrollmentToken({ tenantId: a.tenantId, deviceClass, maxUses: 1, actor: a.personId });
        return done(r, { enrollmentToken: r.token, expiresAt: r.expiresAt, tenantId: a.tenantId, ...(platformKey ? { platformPublicKey: platformKey } : {}) });
      }
      const r = await ownership.bind({ tenantId: a.tenantId, deviceId: b.deviceId, personId: b.personId, actorPersonId: a.personId }); return done(r, { created: r.created });
    } catch { return json(500, { error: "internal_error" }); }
  };
}
