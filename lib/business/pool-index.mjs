/* Route index of the 200 ticket types (AUTO / APPROVAL / GUIDED / ESCALATE) tied to the card's approvalFloor and the PLATFORM FLOOR.
   Platform floor (never lowered by data, a company or a card): a type can reach AUTO only if its card is complete, its impactScope is `device`, its sensitivity is `normal`
   and the card itself allows AUTO. A sensitive, [shared] or [server] type is never automatic. A missing or incomplete card caps the route at APPROVAL (the route index is a hint, not a permission). */
import { POOL } from "./pool-data.mjs";
import { validateCard, rank, FLOORS } from "./catalog-card.mjs";
export { POOL };
export const ROUTES = FLOORS; // AUTO < APPROVAL < GUIDED < ESCALATE in restrictiveness
export const byNumber = (n) => POOL.find((t) => t.n === n) || null;
export const countsByPath = () => POOL.reduce((o, t) => ({ ...o, [t.path]: (o[t.path] || 0) + 1 }), {});
const worse = (a, b) => (rank(a) >= rank(b) ? a : b);
/* -> { route, reasons[] }. `indexPath` is the type's route in the index (or null for "unknown type": treated as ESCALATE). */
export function platformFloor({ indexPath, card } = {}) {
  const reasons = []; let route = FLOORS.includes(indexPath) ? indexPath : "ESCALATE";
  if (!FLOORS.includes(indexPath)) reasons.push("unknown_type");
  const problems = card === undefined || card === null ? ["no_card"] : validateCard(card);
  if (route === "AUTO") {
    if (problems.length) { route = "APPROVAL"; reasons.push(problems[0] === "no_card" ? "no_card" : "incomplete_card"); }
    else if (card.impactScope !== "device") { route = "APPROVAL"; reasons.push("scope_" + card.impactScope); }
    else if (card.sensitivity !== "normal") { route = "APPROVAL"; reasons.push("sensitive"); }
    else if (card.approvalFloor !== "AUTO") { route = worse(route, card.approvalFloor); reasons.push("card_floor_" + card.approvalFloor); }
  } else if (!problems.length) {
    if (card.impactScope !== "device") reasons.push("scope_" + card.impactScope); // already not AUTO; noted for the audit trail
    route = worse(route, card.approvalFloor);
  }
  return { route, reasons };
}
