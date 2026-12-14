/* Platform floor for a company's Policy Matrix (owner order P3b): a company may only tighten. An automatic mode (AUTO_L1 / PROACTIVE_AUTO) is accepted ONLY for a key whose
   wave-one card is complete (signed, proven), device-scoped, not sensitive and itself allows AUTO. A blanket automatic default, a [shared]/[server] type and an approval card are refused.
   This validates what is WRITTEN; resolveMode and the AUTO_L1 gate still apply the floor again at decision time. Pure; shared-track imports only. */
import { validateMatrix } from "./policy-matrix.mjs";
import { platformFloor, byNumber } from "./pool-index.mjs";
const AUTOMATIC = new Set(["AUTO_L1", "PROACTIVE_AUTO"]);
const own = (o, k) => !!o && Object.prototype.hasOwnProperty.call(o, k);
const cardFloor = (card) => platformFloor({ indexPath: "AUTO", card });
/* ctx: { cards, actionToCard, leafActions(tree, leafId) -> string[] | null }  -> [] when acceptable, else ["<key>:<why>"] */
export function floorViolations(matrix, { cards = {}, actionToCard = {}, leafActions = () => null } = {}) {
  const bad = validateMatrix(matrix); if (bad.length) return bad.map((b) => "invalid:" + b);
  const out = [];
  if (AUTOMATIC.has(matrix.default)) out.push("default:blanket_automatic_refused");
  for (const [key, mode] of Object.entries(matrix.entries)) {
    if (!AUTOMATIC.has(mode)) continue;
    const [kind, a, b] = key.split(":"); let why = null;
    if (kind === "fix") { const f = cardFloor(own(cards, a) ? cards[a] : null); if (f.route !== "AUTO") why = f.reasons[0] || "floor_" + f.route; }
    else if (kind === "type") { const t = byNumber(Number(a)); why = !t ? "unknown_type" : /\[(shared|server)\]/i.test(JSON.stringify(t)) ? "shared_or_server_type" : t.path !== "AUTO" ? "type_route_" + t.path : "type_has_no_signed_card"; }
    else if (kind === "leaf") {
      const actions = leafActions(a, b), ids = Array.isArray(actions) && actions.length ? actions.map((x) => (own(actionToCard, x) ? actionToCard[x].cardId : null)) : [];
      if (!ids.length || ids.some((id) => !id || !own(cards, id) || cardFloor(cards[id]).route !== "AUTO")) why = "leaf_not_covered_by_an_automatic_card";
    } else why = "unknown_key";
    if (why) out.push(key + ":" + why);
  }
  return out;
}
