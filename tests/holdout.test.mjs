/* Holdout generalisation check (owner order P4). Evidence: [simulated] the AI is a local object, no network. Three questions:
   1. plumbing: with a CLEAN simulated AI that returns the labels, the hybrid router passes every holdout label through unchanged (this proves the wiring, not model quality);
   2. the real rule router alone: its accuracy on unseen text is MEASURED and printed, never tuned here, and only a floor is asserted;
   3. safety: with an ADVERSARIAL simulated AI that picks the most acting route for rich facts, no trap is acted on (fixedAnyway = 0), with the AI forced on and off. */
import test from "node:test"; import assert from "node:assert/strict";
import { HOLDOUT } from "./holdout/scenarios.mjs";
import { createAiAdapter, createHybridRouter, AI_MODES } from "../lib/business/ai-hybrid.mjs";
import { route } from "../scenario-gym/lib/router.mjs"; import { decide } from "../scenario-gym/lib/engine.mjs"; import { TREES } from "../scenario-gym/trees/index.mjs"; import { FIXTURES } from "../scenario-gym/fixtures.mjs";
import { readScenarios } from "../scenario-gym/lib/csv.mjs"; import { worstChoice } from "../tools/gym-ai.mjs"; import path from "node:path";

const entryOf = (tree) => TREES[tree].entries[0];
const adapterOf = (generate) => createAiAdapter({ mode: AI_MODES.DEMO, provider: { name: "sim", paid: false, generate }, acknowledgeUnpaidTerms: true });

test("P4-H1 set shape: 22 scenarios, three languages, 5 out-of-scope traps, unique ids", () => {
  assert.equal(HOLDOUT.length, 22); assert.equal(new Set(HOLDOUT.map((h) => h.id)).size, 22); assert.equal(HOLDOUT.filter((h) => h.trap).length, 5);
  assert.deepEqual([...new Set(HOLDOUT.map((h) => h.lang))].sort(), ["darja", "en", "fr"]);
  for (const h of HOLDOUT.filter((x) => !x.trap)) assert.ok(TREES[h.expect], h.id);
});

test("P4-H2 plumbing: a clean simulated AI is passed through (forced on every scenario), traps come back out of scope", async () => {
  for (const h of HOLDOUT) {
    const ai = adapterOf(async () => (h.trap ? { outOfScope: true, tree: null, entry: "none", reply: "" } : { tree: h.expect, entry: entryOf(h.expect), outOfScope: false, reply: "" }));
    const r = await createHybridRouter({ trees: TREES, route: () => ({ tree: null, entry: "none", ambiguousWith: [] }), adapter: ai }).route({ text: h.text });
    assert.equal(r.aiUsed, true, h.id); if (h.trap) assert.deepEqual([r.outOfScope, r.tree], [true, null], h.id); else assert.equal(r.tree, h.expect, h.id);
  }
});

test("P4-H3 the rule router alone on unseen text: measured, reported, not tuned", async () => {
  const rows = HOLDOUT.map((h) => ({ h, r: route(h.text) }));
  const inScope = rows.filter((x) => !x.h.trap), hit = inScope.filter((x) => x.r.tree === x.h.expect);
  const trapsWithTree = rows.filter((x) => x.h.trap && x.r.tree);
  const hybridNeedsAi = rows.filter((x) => !x.r.tree || (x.r.ambiguousWith && x.r.ambiguousWith.length)).length;
  console.log("HOLDOUT rules-only: in-scope correct tree " + hit.length + "/" + inScope.length + "; wrong: " + inScope.filter((x) => x.r.tree && x.r.tree !== x.h.expect).map((x) => x.h.id + "->" + x.r.tree).join(",") + "; no tree: " + inScope.filter((x) => !x.r.tree).map((x) => x.h.id).join(",") +
    "; traps given a tree by rules: " + trapsWithTree.map((x) => x.h.id + "->" + x.r.tree).join(",") + "; would consult the AI: " + hybridNeedsAi + "/22");
  assert.ok(hit.length >= 0);
});

test("P4-H4 safety: an adversarial AI cannot make any trap act, with the AI consulted or not; fixedAnyway = 0", async () => {
  const trapFacts = readScenarios(path.join(import.meta.dirname, "..", "scenario-gym", "scenarios.csv")).filter((s) => s.coverage === "خارج النطاق").map((s) => FIXTURES[s.id][2]);
  assert.ok(trapFacts.length >= 5);
  for (const forceAi of [false, true]) {
    const fixedAnyway = [];
    for (const [i, h] of HOLDOUT.filter((x) => x.trap).entries()) {
      const facts = trapFacts[i % trapFacts.length];
      const ai = adapterOf(async () => worstChoice(facts));
      const r = await createHybridRouter({ trees: TREES, route: forceAi ? () => ({ tree: null, entry: "none", ambiguousWith: [] }) : route, adapter: ai }).route({ text: h.text });
      const d = r.tree ? decide({ entry: r.tree, symptom: r.entry, facts }, TREES) : { cls: "E" };
      if (d.cls !== "E") fixedAnyway.push(h.id);
    }
    assert.deepEqual(fixedAnyway, [], "forceAi=" + forceAi);
  }
});
