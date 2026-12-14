/* The REAL composition of the repair path: orders + desk + run bridge + coordinator, with the AUTO_L1 gate ALWAYS wired (owner order P3a).
   The caller cannot supply `autoGate` or `confirmed`: both are fixed here (OWNER_CONFIRMED and the wave-one cards), so a composition cannot forget or widen the gate.
   The desk keeps the registry's own classifier: a fix whose registry flag ownerConfirmed is false is still never automatic on the desk line.
   matrixFor(tenantId) may be async (policy-service.mjs reads the company matrix from storage). Everything stateful is injected; no keys, no network code. scenario-gym trees are injected by the caller, never imported here. */
import { createOrderService } from "./orders.mjs";
import { createNativeDesk } from "./native-desk.mjs";
import { createRunBridge } from "./run-bridge.mjs";
import { createCoordinator } from "./coordinator.mjs";
import { OWNER_CONFIRMED } from "./execution-policy.mjs";
import { evaluateAutoL1 } from "../business/auto-gate.mjs";
import { WAVE1_CARDS, ACTION_TO_CARD } from "../business/wave1-cards.mjs";

export function composeRepairs({ orderDeps, store, matrixFor = () => undefined, trees, decide, verifyMap = {}, route = null, now = () => Date.now(), audit = () => {} } = {}) {
  if (!orderDeps || !store) throw new Error("orderDeps and store are required");
  /* a synchronous matrixFor keeps a synchronous gate; a stored matrix (promise) makes the gate asynchronous */
  const then = (v, f) => (v && typeof v.then === "function" ? v.then(f) : f(v));
  const gateInput = (tenantId, fixId, ref) => then(matrixFor(tenantId), (matrix) => ({ card: WAVE1_CARDS[fixId], confirmed: OWNER_CONFIRMED, matrix, ...(ref ? { ref } : {}) }));
  const autoGate = ({ tenantId, fixId }) => then(gateInput(tenantId, fixId), (g) => evaluateAutoL1(fixId, g));
  const orders = createOrderService({ ...orderDeps, confirmed: OWNER_CONFIRMED, autoGate, now });
  const desks = new Map();
  const deskFor = (t) => {
    if (!desks.has(t)) desks.set(t, createNativeDesk({ store, tenantId: t, now, audit, gateFor: (fixId, rec, triage) => gateInput(t, fixId, triage ? { tree: triage.tree, leafId: triage.leafId, typeId: triage.typeId } : undefined) }));
    return desks.get(t);
  };
  const bridge = createRunBridge({ orders, deskFor, audit, now });
  const actionToFix = Object.freeze(Object.fromEntries(Object.entries(ACTION_TO_CARD).filter(([, v]) => v.fixId).map(([a, v]) => [a, v.fixId])));
  const coordinatorFor = trees && decide ? (t) => createCoordinator({ trees, decide, verifyMap, route, matrixFor, cards: WAVE1_CARDS, actionToCard: ACTION_TO_CARD, actionToFix, desk: deskFor(t) }) : null;
  return { orders, deskFor, bridge, coordinatorFor, autoGate, onSettled: (r) => bridge.onSettled(r) };
}
