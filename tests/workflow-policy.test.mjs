/* Owner's CI policy, enforced on EVERY workflow file [source-proven; text lint, no YAML library]: windows-2025 only, actions pinned to a full SHA, timeout on every job,
   permissions contents:read only, npm cache on setup-node, no secrets, no pull_request_target, no persisted checkout credentials. Says nothing about whether a workflow RUNS. */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

const DIR = path.resolve(import.meta.dirname, "../.github/workflows");
export function lint(name, src) {
  const out = [], lines = src.split(/\r?\n/).filter((l) => !/^\s*#/.test(l)).map((l) => l.replace(/\s+#.*$/, ""));
  const t = lines.join("\n");
  const top = t.match(/^permissions:\s*\n((?:[ \t]+.*\n?)+)/m);
  if (!top || !/^\s+contents:\s*read\s*$/m.test(top[1]) || top[1].trim().split("\n").length !== 1) out.push("top-level permissions must be exactly contents: read");
  if (/^\s+permissions:/m.test(t)) out.push("job-level permissions are not allowed (they could widen the token)");
  if (/pull_request_target/.test(t)) out.push("pull_request_target is forbidden");
  if (/\$\{\{\s*secrets\./.test(t) || /\bsecrets:\s*inherit/.test(t)) out.push("secrets are not used in these workflows");
  const runsOn = [...t.matchAll(/^\s+runs-on:\s*(.+)$/gm)].map((m) => m[1].trim());
  if (!runsOn.length) out.push("no jobs");
  for (const r of runsOn) if (r !== "windows-2025" && !(name === "windows11-validation.yml" && r === "windows-11-arm")) out.push("runs-on must be windows-2025, got " + r);   // the ONE documented exception: Windows 11 client exists on hosted runners only as windows-11-arm
  const jobs = t.split(/^jobs:\s*$/m)[1] || "", heads = [...jobs.matchAll(/^  ([A-Za-z0-9_-]+):\s*$/gm)];
  if (heads.length !== runsOn.length) out.push("jobs vs runs-on count mismatch");
  heads.forEach((h, i) => { const body = jobs.slice(h.index, i + 1 < heads.length ? heads[i + 1].index : undefined); const m = body.match(/^\s+timeout-minutes:\s*(\d+)\s*$/m); if (!m || +m[1] < 1 || +m[1] > 60) out.push("job " + h[1] + " needs timeout-minutes 1..60"); });
  for (const m of t.matchAll(/^\s*-?\s*uses:\s*(\S+)\s*$/gm)) if (!/^[\w.-]+\/[\w./-]+@[0-9a-f]{40}$/.test(m[1])) out.push("action not pinned to a full SHA: " + m[1]);
  const blocks = t.split(/^\s*- uses:/m).slice(1);
  for (const b of blocks) {
    if (/^\s*actions\/setup-node@/.test(b) && !/^\s+cache:\s*npm\s*$/m.test(b)) out.push("setup-node without cache: npm");
    if (/^\s*actions\/setup-python@/.test(b) && !/^\s+cache:\s*pip\s*$/m.test(b)) out.push("setup-python without cache: pip");
    if (/^\s*actions\/checkout@/.test(b) && !/^\s+persist-credentials:\s*false\s*$/m.test(b)) out.push("checkout without persist-credentials: false");
  }
  return out;
}
const files = fs.existsSync(DIR) ? fs.readdirSync(DIR).filter((f) => /\.ya?ml$/.test(f)) : [];
test("WP-00 non-vacuity: both workflows exist", () => { assert.ok(files.includes("endpoint-agent.yml")); assert.ok(files.includes("windows-package.yml")); });
for (const f of files) test("WP-01 " + f + " satisfies the CI policy", () => assert.deepEqual(lint(f, fs.readFileSync(path.join(DIR, f), "utf8")), []));
test("WP-02 the linter itself rejects each violation (mutation check on the rule set)", () => {
  const good = fs.readFileSync(path.join(DIR, "windows-package.yml"), "utf8"), sha = "11bd71901bbe5b1630ceea73d27597364c9af683";
  assert.deepEqual(lint("g", good), []);
  const bad = (a, b) => assert.notDeepEqual(lint("b", good.replace(a, b)), [], a + " -> " + b);
  assert.notDeepEqual(lint("b", good.replace("runs-on: windows-2025", "runs-on: windows-11-arm")), [], "windows-11-arm is allowed only in windows11-validation.yml");
  bad("runs-on: windows-2025", "runs-on: windows-latest"); bad("runs-on: windows-2025", "runs-on: ubuntu-latest");
  bad("timeout-minutes: 40", "timeout-minutes: 0"); bad("    timeout-minutes: 40\n", ""); bad("timeout-minutes: 40", "timeout-minutes: 600");
  bad("actions/checkout@" + sha, "actions/checkout@v4"); bad("actions/checkout@" + sha, "actions/checkout@" + sha.slice(0, 39));
  bad("permissions:\n  contents: read", "permissions:\n  contents: write"); bad("permissions:\n  contents: read", "permissions:\n  contents: read\n  id-token: write");
  bad("cache: npm", "cache: yarn"); bad("persist-credentials: false", "persist-credentials: true");
  bad("on:\n  workflow_dispatch:", "on:\n  pull_request_target:\n  workflow_dispatch:");
  bad("        shell: pwsh\n        env:", "        shell: pwsh\n        env:\n          X: ${{ secrets.TOKEN }}");
  bad("    timeout-minutes: 40", "    timeout-minutes: 40\n    permissions:\n      contents: read");
});
