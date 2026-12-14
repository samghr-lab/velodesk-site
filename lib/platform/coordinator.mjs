/* Coordinator: TREES + engine.decide + VERIFY (all INJECTED, read-only; scenario-gym is never modified or imported from lib) -> a PLAN bound to the catalog card, the company Policy Matrix and
   (through the desk) the Circuit Breaker + Cooldown. It decides nothing about execution by itself: it builds the `triage` the native desk evaluates (decideRemediation) and the evidence the
   L2 Handoff Bundle carries (tree, leafId, typeId, evidence, designated verification atoms).
   route: ESCALATE (leaf class E or no leaf) | GUIDED (class G) | APPROVAL or AUTO (class X, after the platform floor + matrix). A leaf's action atoms are mapped to an Agent fixId ONLY through
   `actionToFix` (explicit table); an atom without an entry never becomes a fix (it stays a human step). */
import { platformFloor, byNumber } from "../business/pool-index.mjs";
import { resolveMode } from "../business/policy-matrix.mjs";
import { rank } from "../business/catalog-card.mjs";
export const DEFAULT_ACTION_TO_FIX = Object.freeze({ dns_reset: "dns" });
export function createCoordinator({ trees, decide, verifyMap = {}, actionToFix = DEFAULT_ACTION_TO_FIX, leafToType = {}, cards = {}, actionToCard = {}, matrixFor = () => undefined, desk = null, route: routeText = null } = {}) {
  if (!trees || typeof decide !== "function") throw new Error("trees and decide are required (injected)");
  const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
  const designated = (d) => { const l = d.tree && d.leaf ? trees[d.tree]?.leaves?.find((x) => x.id === d.leaf) : null; if (!l) return []; if (Array.isArray(l.verify) && l.verify.length) return l.verify; const v = verifyMap[d.tree + ":" + d.leaf]; return v && Array.isArray(v.atoms) ? v.atoms : []; };
  function plan({ tenantId, entry, symptom, facts = {}, symptomText, aiRouted = false, outOfScope = false, matrix } = {}) {
    if (outOfScope) return { tree: null, leafId: null, evidence: [], designatedVerify: [], reason: "out_of_scope", cls: "E", typeId: null, route: "ESCALATE", triage: { status: "needs_triage", tree: null, leafId: null, typeId: null, evidence: [] }, fixId: null, mode: "DISABLED", reasons: ["out_of_scope"] };
    let e = entry, sy = symptom;
    if ((!e || !sy) && typeof routeText === "function" && typeof symptomText === "string") { const r = routeText(symptomText); e = r.tree; sy = r.entry; }
    const d = e ? decide({ entry: e, symptom: sy, facts }, trees) : { cls: "E", source: "default", reason: "no_tree", actions: ["escalate:none"], verify: [], trail: [] };
    const base = { tree: d.tree || e || null, leafId: d.leaf || null, evidence: [...(d.evidence || [])], designatedVerify: designated(d), reason: d.reason || null, cls: d.cls };
    const typeId = d.tree && d.leaf && own(leafToType, d.tree + ":" + d.leaf) ? leafToType[d.tree + ":" + d.leaf] : null;
    const triage = { status: d.source === "leaf" && !d.reason ? "decided" : "needs_triage", tree: base.tree, leafId: base.leafId, typeId, evidence: base.evidence };
    if (d.cls === "E" || d.source !== "leaf" || d.reason) return { ...base, typeId, route: "ESCALATE", triage, fixId: null, mode: "DISABLED", reasons: [d.reason || "leaf_escalates"] };
    /* the wave-one card of the leaf's first mapped action: information for the engineer, and a floor that can only TIGHTEN (drafts included) */
    const hit = (d.actions || []).map((a) => String(a)).find((a) => own(actionToCard, a)), cardId = hit ? actionToCard[hit].cardId : null, floorOf = cardId && own(cards, cardId) ? cards[cardId].approvalFloor : null;
    base.cardId = cardId;
    if (d.cls === "G") return { ...base, typeId, route: "GUIDED", triage, fixId: null, mode: "GUIDE_ONLY", reasons: ["guided_leaf"] };
    const atom = (d.actions || []).map((a) => String(a)).find((a) => own(actionToFix, a));
    const fixId = atom ? actionToFix[atom] : null;
    if (!fixId) {
      const route = floorOf && rank(floorOf) > rank("APPROVAL") ? floorOf : "APPROVAL";
      return { ...base, typeId, route, triage, fixId: null, mode: route === "APPROVAL" ? "APPROVAL_L2" : route === "GUIDED" ? "GUIDE_ONLY" : "DISABLED", reasons: ["no_agent_fix_for_actions"] };
    }
    const type = Number.isInteger(typeId) ? byNumber(typeId) : null, card = cards[fixId];
    const floor = platformFloor({ indexPath: type ? type.path : "AUTO", card });
    const m = resolveMode({ matrix: matrix !== undefined ? matrix : matrixFor(tenantId), route: floor.route, fixId, tree: base.tree, leafId: base.leafId, typeId });
    if (aiRouted) { // a tree the AI chose is a suggestion: never automatic, a person confirms the triage
      const route = floor.route === "AUTO" ? "APPROVAL" : floor.route, mode = m.mode === "AUTO_L1" || m.mode === "PROACTIVE_AUTO" ? "APPROVAL_L2" : m.mode;
      return { ...base, typeId, route, floorReasons: floor.reasons, triage: { ...triage, status: "needs_triage", fixId }, fixId, mode, companyMode: m.companyMode, reasons: ["ai_routed"] };
    }
    return { ...base, typeId, route: floor.route, floorReasons: floor.reasons, triage: { ...triage, fixId }, fixId, mode: m.mode, companyMode: m.companyMode, reasons: [] };
  }
  /* plan + hand to the desk (NEW -> DIAGNOSING and the auto/escalate decision taken by desk.diagnose with the injected gate) */
  async function diagnose({ tenantId, ticketId, ...input }) {
    if (!desk || typeof desk.diagnose !== "function") throw new Error("a desk is required");
    const p = plan({ tenantId, ...input, matrix: input.matrix !== undefined ? input.matrix : await matrixFor(tenantId) });
    const lines = [`tree=${p.tree || "-"} leaf=${p.leafId || "-"} class=${p.cls}`, ...(p.cardId ? ["card:" + p.cardId] : []), ...p.designatedVerify.map((a) => "verify:" + a), ...p.evidence.map((x) => "evidence:" + x)];
    const r = await desk.diagnose(ticketId, { triage: p.triage, diagnostics: lines });
    return { plan: p, result: r };
  }
  return { plan, diagnose };
}
