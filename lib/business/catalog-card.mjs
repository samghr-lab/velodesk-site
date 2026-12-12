/* CatalogCard validator (Ren's catalog-entry-schema-v1 + the platform floor). A fix is eligible for AUTOMATIC execution only if its card is COMPLETE.
   The seven mandatory fields:
     impactScope        device | shared | server        (shared/server can never be automatic)
     requiredEvidence   non-empty list: what must be proven before this fix is chosen (the user's word alone is not evidence)
     preconditions      non-empty list: all must hold before the first change
     approvalFloor      AUTO | APPROVAL | GUIDED | ESCALATE: the MOST automated route this card allows
     rollbackPlan       { description, tested:boolean }
     verificationMethod { kind: measurement | user_observation | functional_test, description }   ("the command ran" is not verification)
     stopAndEscalateRules non-empty list of rules
   State fields: proofLevel classified | verified_windows | field_proven; ownerSignature { by, at (ISO), version }; sensitivity normal | high.
   A card never carries a command, script or argument (commands live only in lib/fix/catalog.mjs). Unknown keys are refused. Pure; no imports of other tracks. */
export const SCOPES = Object.freeze(["device", "shared", "server"]);
export const FLOORS = Object.freeze(["AUTO", "APPROVAL", "GUIDED", "ESCALATE"]); // least -> most restrictive
export const PROOF_LEVELS = Object.freeze(["classified", "verified_windows", "field_proven"]);
export const VERIFY_KINDS = Object.freeze(["measurement", "user_observation", "functional_test"]);
export const SENSITIVITIES = Object.freeze(["normal", "high"]);
const KEYS = ["fixId", "impactScope", "requiredEvidence", "preconditions", "approvalFloor", "rollbackPlan", "verificationMethod", "stopAndEscalateRules", "proofLevel", "ownerSignature", "sensitivity"];
const FORBIDDEN = /^(command|cmd|script|args?|argv|shell|powershell|exec)$/i;
const isObj = (x) => x && typeof x === "object" && !Array.isArray(x);
const str = (x, n = 300) => typeof x === "string" && x.trim() !== "" && x.length <= n;
const list = (x) => Array.isArray(x) && x.length >= 1 && x.length <= 30 && x.every((i) => str(i, 300));
export const rank = (floor) => FLOORS.indexOf(floor);
/* -> array of problems ([] = complete) */
export function validateCard(c) {
  if (!isObj(c)) return ["not_an_object"];
  const e = [];
  for (const k of Object.keys(c)) { if (FORBIDDEN.test(k)) e.push("forbidden_key:" + k); else if (!KEYS.includes(k)) e.push("unknown_key:" + k); }
  if (!str(c.fixId, 80)) e.push("fixId");
  if (!SCOPES.includes(c.impactScope)) e.push("impactScope");
  if (!list(c.requiredEvidence)) e.push("requiredEvidence");
  if (!list(c.preconditions)) e.push("preconditions");
  if (!FLOORS.includes(c.approvalFloor)) e.push("approvalFloor");
  if (!isObj(c.rollbackPlan) || !str(c.rollbackPlan.description) || typeof c.rollbackPlan.tested !== "boolean") e.push("rollbackPlan");
  if (!isObj(c.verificationMethod) || !VERIFY_KINDS.includes(c.verificationMethod.kind) || !str(c.verificationMethod.description) || /^(the )?command (was )?(run|executed)\b/i.test(c.verificationMethod.description.trim())) e.push("verificationMethod");
  if (!list(c.stopAndEscalateRules)) e.push("stopAndEscalateRules");
  if (!PROOF_LEVELS.includes(c.proofLevel)) e.push("proofLevel");
  if (!isObj(c.ownerSignature) || !str(c.ownerSignature.by, 80) || !(typeof c.ownerSignature.at === "string" && /^\d{4}-\d{2}-\d{2}T/.test(c.ownerSignature.at) && !Number.isNaN(Date.parse(c.ownerSignature.at))) || !str(c.ownerSignature.version, 20)) e.push("ownerSignature");
  if (!SENSITIVITIES.includes(c.sensitivity)) e.push("sensitivity");
  return e;
}
export const isCompleteCard = (c) => validateCard(c).length === 0;
/* A registry of cards: { [fixId]: card }. Invalid cards are simply absent (a card that is not complete never enters automatic execution). */
export function loadCards(raw) {
  const cards = {}, rejected = {};
  if (!isObj(raw)) return { cards, rejected };
  for (const [id, c] of Object.entries(raw)) { const p = validateCard(c); if (!p.length && c.fixId === id) cards[id] = Object.freeze({ ...c }); else rejected[id] = p.length ? p : ["fixId_mismatch"]; }
  return { cards: Object.freeze(cards), rejected };
}
