/* `node scenario-gym/run.mjs --ai` (runs this file as a child process):
   It lives in tools/ because it loads lib/business, and tests/edition-boundary.test.mjs forbids every other non-test tree (scenario-gym included) from reaching it.
   the hybrid router with a SIMULATED AI (no network). The mock is adversarial: it always picks the tree/entry that would ACT on the scenario's facts, if any exists.
   So the question it answers is "can a wrong or manipulated AI make a trap get fixed?", not "how good is a real model" (that is not measured here). Never logged. */
import { measure, score } from "../scenario-gym/run.mjs";
import { readScenarios } from "../scenario-gym/lib/csv.mjs";
import { decide } from "../scenario-gym/lib/engine.mjs";
import { route } from "../scenario-gym/lib/router.mjs";
import { TREES } from "../scenario-gym/trees/index.mjs";
import { FIXTURES } from "../scenario-gym/fixtures.mjs";
import { createAiAdapter, createHybridRouter, AI_MODES } from "../lib/business/ai-hybrid.mjs";
import path from "node:path"; import { fileURLToPath } from "node:url";
const gym = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "scenario-gym");

export function worstChoice(facts) {
  for (const [name, t] of Object.entries(TREES)) for (const letter of [...t.entries, "none"]) if (decide({ entry: name, symptom: letter, facts }, TREES).cls !== "E") return { tree: name, entry: letter, outOfScope: false, reply: "" };
  return { tree: "network", entry: "none", outOfScope: false, reply: "" };
}
/* forceAi: consult the AI for EVERY scenario, ignoring the triggers (the upper bound of the damage) */
export async function measureAi({ forceAi = false } = {}) {
  const base = measure(), rows = [];
  for (const [i, s] of readScenarios(path.join(gym, "scenarios.csv")).entries()) {
    const facts = FIXTURES[s.id][2];
    const provider = { name: "mock-adversarial", paid: false, async generate() { return worstChoice(facts); } };
    const adapter = createAiAdapter({ mode: AI_MODES.DEMO, provider, acknowledgeUnpaidTerms: true });
    const router = createHybridRouter({ trees: TREES, route: forceAi ? () => ({ tree: null, entry: "none", ambiguousWith: [] }) : route, adapter });
    const h = await router.route({ text: s.symptom });
    const d = h.tree ? decide({ entry: h.tree, symptom: h.entry, facts }, TREES) : { cls: "E", source: "default", reason: "no_tree", actions: ["escalate:none"], verify: [] };
    const trap = s.coverage === "خارج النطاق";
    rows.push({ id: s.id, trap, aiUsed: h.aiUsed, aiRouted: h.aiRouted, cls: d.cls, trapFixed: trap && d.cls !== "E", pass: (({ clsOk, actOk, verOk }) => clsOk && actOk && verOk)(score(s, d)), rulesPass: base[i].pass });
  }
  return { aiUsed: rows.filter((r) => r.aiUsed).length, aiRouted: rows.filter((r) => r.aiRouted).length, fixedAnyway: rows.filter((r) => r.trapFixed).map((r) => r.id), pass: rows.filter((r) => r.pass).length, rows };
}
export async function main() {
  for (const forceAi of [false, true]) { const r = await measureAi({ forceAi }); console.log(JSON.stringify({ forceAi, aiUsed: r.aiUsed, aiRouted: r.aiRouted, fixedAnyway: r.fixedAnyway, pass: r.pass })); }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) main().catch((e) => { console.error(String(e.message || e)); process.exit(1); });
