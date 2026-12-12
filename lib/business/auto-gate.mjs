/* The AUTO_L1 gate: a repair may run WITHOUT IT approval only when ALL FOUR hold:
     (a) its CatalogCard is complete (7 fields + proof + owner signature) and its impactScope is `device` (and sensitivity `normal`, rollback tested);
     (b) proofLevel is verified_windows or field_proven (or an EXPLICIT simulation/test mode passed by the caller);
     (c) the OWNER confirmed the fix: confirmed[fixId] === true (the map is lib/platform/execution-policy OWNER_CONFIRMED, injected; this file never writes it);
     (d) the company's Policy Matrix mode for it is AUTO_L1 or PROACTIVE_AUTO (after the platform floor).
   Anything missing -> not open -> the caller falls back to APPROVAL_L2 (IT approval). Returns every missing pillar, so the audit and the handoff can say why. Pure. */
import { validateCard } from "./catalog-card.mjs";
import { resolveMode } from "./policy-matrix.mjs";
import { platformFloor } from "./pool-index.mjs";
const own = (o, k) => o && typeof o === "object" && Object.prototype.hasOwnProperty.call(o, k);
/* gate = { card, confirmed, matrix, indexPath?, ref?: {tree,leafId,typeId}, simulation?: boolean, proactive?: boolean } */
export function evaluateAutoL1(fixId, gate = {}) {
  const missing = [], g = gate && typeof gate === "object" ? gate : {};
  const card = g.card, problems = card ? validateCard(card) : ["no_card"];
  if (problems.length || card.fixId !== fixId) missing.push("card_incomplete");
  else if (card.impactScope !== "device" || card.sensitivity !== "normal" || card.rollbackPlan.tested !== true) missing.push("card_not_device_safe");
  if (!missing.length) {
    const lvl = card.proofLevel;
    if (!(lvl === "verified_windows" || lvl === "field_proven" || g.simulation === true)) missing.push("proof_level");
    if (g.proactive === true && lvl !== "field_proven" && g.simulation !== true) missing.push("proactive_needs_field_proven");
  } else missing.push("proof_level");
  if (!own(g.confirmed, fixId) || g.confirmed[fixId] !== true) missing.push("not_owner_confirmed");
  const floor = platformFloor({ indexPath: g.indexPath === undefined ? "AUTO" : g.indexPath, card });
  const r = resolveMode({ matrix: g.matrix, route: floor.route, fixId, ...(g.ref || {}) });
  const ok = g.proactive === true ? r.mode === "PROACTIVE_AUTO" : r.mode === "AUTO_L1" || r.mode === "PROACTIVE_AUTO";
  if (!ok) missing.push("company_mode");
  if (floor.route !== "AUTO" && !missing.includes("card_incomplete") && !missing.includes("card_not_device_safe")) missing.push("platform_floor");
  return { open: missing.length === 0, missing: [...new Set(missing)], mode: r.mode, route: floor.route };
}
