/* The company's Policy Matrix (owner order P3b): stored per tenant, read by staff, changed by a lead. The PLATFORM FLOOR is enforced on write (lib/business/policy-floor.mjs) and applied
   again at decision time (resolveMode + AUTO_L1 gate). Every change needs a durable audit record first. An unreadable or invalid stored matrix means the default (approval for everything). */
import { scopedStore } from "../store/tenant-store.mjs";
import { DEFAULT_MATRIX, validateMatrix } from "../business/policy-matrix.mjs";
import { floorViolations } from "../business/policy-floor.mjs";
import { WAVE1_CARDS, ACTION_TO_CARD } from "../business/wave1-cards.mjs";
import { json, parseBody, routeOf, authorized, STAFF } from "./http-util.mjs";

export function createPolicyService({ store, trees = {}, auditStrict, now = () => Date.now(), cards = WAVE1_CARDS, actionToCard = ACTION_TO_CARD } = {}) {
  if (!store || typeof auditStrict !== "function") throw new Error("store and auditStrict required");
  const leafActions = (tree, leafId) => (Object.prototype.hasOwnProperty.call(trees, tree) ? trees[tree].leaves.find((l) => l.id === leafId)?.actions || null : null);
  const KEY = "policy/matrix";
  async function entry(tenantId) { const e = await scopedStore(store, tenantId).get(KEY); return e ? { ...e, matrix: e.value.matrix } : null; }
  return {
    async matrixFor(tenantId) { try { const e = await entry(tenantId); return e && !validateMatrix(e.matrix).length ? e.matrix : DEFAULT_MATRIX; } catch { return DEFAULT_MATRIX; } },
    async read(tenantId) { const e = await entry(tenantId); return e ? { matrix: e.matrix, revision: e.value.revision, updatedBy: e.value.updatedBy } : { matrix: DEFAULT_MATRIX, revision: 0, updatedBy: null }; },
    async write(tenantId, matrix, { actor, revision } = {}) {
      const bad = floorViolations(matrix, { cards, actionToCard, leafActions }); if (bad.length) return { ok: false, error: "below_platform_floor", detail: bad.slice(0, 20) };
      if (Object.keys(matrix.entries).length > 500) return { ok: false, error: "too_many_entries" };
      const s = scopedStore(store, tenantId), e = await s.get(KEY), rev = e ? e.value.revision : 0;
      if (revision !== rev) return { ok: false, error: "revision_conflict", revision: rev };
      const value = { matrix: { version: 1, default: matrix.default, entries: { ...matrix.entries } }, revision: rev + 1, updatedBy: actor, updatedAt: now() };
      try { if (!(await auditStrict({ type: "policy_matrix_changed", ts: now(), tenantId, actor, revision: rev + 1, default: matrix.default, entries: Object.entries(matrix.entries).map(([k, v]) => k + "=" + v).join(",").slice(0, 2000) }))) throw new Error("not written"); }
      catch { return { ok: false, error: "audit_unavailable" }; }
      return (e ? await s.putIfMatch(KEY, value, e.etag) : await s.putIfNew(KEY, value)) ? { ok: true, revision: rev + 1 } : { ok: false, error: "revision_conflict" };
    },
  };
}

/* GET /api/policy (staff) | PUT /api/policy {revision, matrix} (lead) */
export function createPolicyApi({ policy, authorize } = {}) {
  if (!policy || typeof authorize !== "function") throw new Error("policy and authorize required");
  return async function handle(req = {}) {
    if (routeOf(req.path) !== "/api/policy") return json(404, { error: "not_found" });
    const a = await authorized(authorize, req); if (!a) return json(401, { error: "unauthorized" });
    if (!STAFF.includes(a.actor)) return json(403, { error: "forbidden" });
    try {
      if (req.method === "GET") return json(200, await policy.read(a.tenantId));
      if (req.method !== "PUT") return json(405, { error: "method_not_allowed" });
      if (a.actor !== "it_approver") return json(403, { error: "lead_only" });
      const b = parseBody(req.body); if (!b || !Object.keys(b).every((k) => k === "matrix" || k === "revision")) return json(400, { error: "bad_request" });
      const r = await policy.write(a.tenantId, b.matrix, { actor: a.personId, revision: b.revision });
      return json(r.ok ? 200 : r.error === "revision_conflict" ? 409 : r.error === "audit_unavailable" ? 503 : 422, r);
    } catch { return json(500, { error: "internal_error" }); }
  };
}
