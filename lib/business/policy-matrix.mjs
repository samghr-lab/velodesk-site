/* Per-company Policy Matrix: for each action / leaf / ticket type a company sets one mode.
     DISABLED        the platform does nothing for it (hand to a person)
     GUIDE_ONLY      the platform only guides the employee / technician
     APPROVAL_L2     the platform may run it after a technician/lead approval (the default for everything)
     AUTO_L1         the platform may run it without approval, only if the AUTO_L1 gate (card + proof + OWNER_CONFIRMED + this mode) is fully open
     PROACTIVE_AUTO  like AUTO_L1 and the platform may also start it without an employee request (needs proofLevel field_proven)
   A company can only TIGHTEN the platform floor, never loosen it: the effective mode is the MORE RESTRICTIVE of the company's mode and the cap that the floor route allows.
   Keys: "fix:<fixId>" | "leaf:<tree>:<leafId>" | "type:<n>" (most specific wins: leaf, then type, then fix, then default). An invalid matrix fails closed to the default. Pure. */
import { isObj } from "../fix/util.mjs";
export const MODES = Object.freeze(["DISABLED", "GUIDE_ONLY", "APPROVAL_L2", "AUTO_L1", "PROACTIVE_AUTO"]); // most restrictive -> least
export const DEFAULT_MATRIX = Object.freeze({ version: 1, default: "APPROVAL_L2", entries: Object.freeze({}) });
const KEY_RE = /^(fix:[a-z][a-z0-9._-]{0,60}|leaf:[a-z]{2,20}:[A-Za-z0-9._-]{1,30}|type:[1-9][0-9]{0,2})$/;
export function validateMatrix(m) {
  if (!isObj(m)) return ["not_an_object"];
  const e = [];
  if (m.version !== 1) e.push("version");
  if (!MODES.includes(m.default)) e.push("default");
  if (!isObj(m.entries)) return e.concat("entries");
  for (const [k, v] of Object.entries(m.entries)) { if (!KEY_RE.test(k)) e.push("key:" + k); else if (!MODES.includes(v)) e.push("mode:" + k); }
  return e;
}
export const usableMatrix = (m) => (validateMatrix(m).length ? DEFAULT_MATRIX : m);
const idx = (mode) => MODES.indexOf(mode);
/* the most automatic mode the floor route allows */
export const capForRoute = (route) => (route === "AUTO" ? "PROACTIVE_AUTO" : route === "APPROVAL" ? "APPROVAL_L2" : route === "GUIDED" ? "GUIDE_ONLY" : "DISABLED");
export function companyMode(matrix, { fixId, tree, leafId, typeId } = {}) {
  const m = usableMatrix(matrix), e = m.entries;
  const keys = [tree && leafId ? "leaf:" + tree + ":" + leafId : null, Number.isInteger(typeId) ? "type:" + typeId : null, fixId ? "fix:" + fixId : null];
  for (const k of keys) if (k && Object.prototype.hasOwnProperty.call(e, k)) return e[k];
  return m.default;
}
/* -> { mode, companyMode, cap, valid } */
export function resolveMode({ matrix, route, ...ref } = {}) {
  const cm = companyMode(matrix, ref), cap = capForRoute(route);
  return { mode: idx(cm) <= idx(cap) ? cm : cap, companyMode: cm, cap, valid: validateMatrix(matrix).length === 0 };
}
