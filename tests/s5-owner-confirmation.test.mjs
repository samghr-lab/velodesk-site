/* S5 D3 guard: OWNER_CONFIRMED may only contain fixes the owner confirmed in docs/owner-decisions/fix-confirmations.json (decidedBy + decidedAt + scope). Claude never writes that file. */
import test from "node:test"; import assert from "node:assert/strict"; import fs from "node:fs"; import path from "node:path";
import { OWNER_CONFIRMED, SYSTEM_CLASS, classify } from "../lib/platform/execution-policy.mjs";
const D = JSON.parse(fs.readFileSync(path.resolve(import.meta.dirname, "../docs/owner-decisions/fix-confirmations.json"), "utf8")).decisions;
test("S5-OC1 every confirmed fix has a complete owner decision record; every record names a known fix", () => {
  for (const f of Object.keys(OWNER_CONFIRMED)) { const d = D[f]; assert.ok(d && d.confirmed === true, f + " confirmed in code without an owner record");
    assert.ok(typeof d.decidedBy === "string" && d.decidedBy.length > 1 && /^\d{4}-\d{2}-\d{2}$/.test(d.decidedAt) && typeof d.scope === "string" && d.scope.length > 5, f + ": incomplete record"); }
  for (const f of Object.keys(D)) assert.ok(Object.hasOwn(SYSTEM_CLASS, f), "unknown fix in decisions: " + f); });
test("S5-OC2 a 'human' fix can never be confirmed into execution, whatever the record says", () => {
  for (const f of Object.keys(SYSTEM_CLASS).filter((k) => SYSTEM_CLASS[k] === "human")) assert.equal(classify({ fixId: f, confirmed: { [f]: true } }).category, "human"); });
test("S5-OC3 without a record the code and the records agree: nothing executes (no confirmation was given)", () => { assert.deepEqual(Object.keys(OWNER_CONFIRMED).sort(), Object.keys(D).filter((k) => D[k].confirmed === true).sort()); });
