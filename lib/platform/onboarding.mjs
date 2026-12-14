/* POST /api/onboarding (owner order P3b): one route, fixed steps. Nothing here creates trust by itself:
     company         platform owner; the OWNER-SIGNED company record (lib/authority/companies.mjs verifies the signature; this route holds no key)
     employee        platform owner or the company's lead; role employee | technician (a lead comes only from the signed record)
     device_token    the company's lead; one-use enrollment token for one device (returned once, never stored in clear)
     device_mapping  the company's lead; UserDeviceMapping (lib/identity/device-ownership.mjs) */
import { json, parseBody, routeOf, authorized, isPlain } from "./http-util.mjs";

const FIELDS = { company: ["record", "signature"], employee: ["tenantId", "entraObjectId", "role", "displayName"], device_token: ["deviceClass"], device_mapping: ["deviceId", "personId"] };
export function createOnboardingApi({ companies, persons, devices, ownership, authorize, ownerPersonIds = [] } = {}) {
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
      if (b.step === "company") {
        if (!isOwner) return json(403, { error: "platform_owner_only" });
        if (!isPlain(b.record) || typeof b.signature !== "string") return json(400, { error: "bad_request" });
        const r = await companies.create(b.record, b.signature); return done(r, { tenantId: r.tenantId, firstLeadPersonId: r.firstLeadPersonId, created: r.created });
      }
      if (b.step === "employee") {
        const tenantId = b.tenantId === undefined ? a.tenantId : b.tenantId;
        if (tenantId !== a.tenantId && !isOwner) return json(403, { error: "other_company" });
        if (!["employee", "technician"].includes(b.role)) return json(422, { ok: false, error: "bad_role" });
        const r = await persons.ensurePerson({ tenantId, entraObjectId: b.entraObjectId, role: b.role, displayName: typeof b.displayName === "string" ? b.displayName : "", actor: a.personId });
        return done(r, { personId: r.personId, created: r.created });
      }
      if (!isLead) return json(403, { error: "lead_only" }); // the owner alone does not reach into a company's devices
      if (b.step === "device_token") {
        const r = await devices.issueEnrollmentToken({ tenantId: a.tenantId, deviceClass: b.deviceClass || "managed", maxUses: 1, actor: a.personId });
        return done(r, { enrollmentToken: r.token, expiresAt: r.expiresAt });
      }
      const r = await ownership.bind({ tenantId: a.tenantId, deviceId: b.deviceId, personId: b.personId, actorPersonId: a.personId }); return done(r, { created: r.created });
    } catch { return json(500, { error: "internal_error" }); }
  };
}
