/* Phase 3, station 4: the Endpoint Agent (agent/endpoint/VeloDesk-EndpointAgent.ps1).
   Evidence levels: static checks and generator drift = [source-proven]; the PowerShell parity tests run the Agent's own functions under PowerShell 7 on LINUX (a software P-256 key stands in for CNG) = [simulated], NOT Windows.
   They are SKIPPED (visibly) when no pwsh exists; set VELODESK_REQUIRE_PWSH=1 to make a missing pwsh a failure (the CI workflow does). */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { spawnSync } from "node:child_process";
import { rebuild, PS } from "../tools/build-endpoint-agent.mjs";
import { catalogStepProblems, toolOfStep, stepsOf, FIRST_WORD_TOOL } from "../lib/fix/step-tools.mjs";
import { guardProblems, GUARDED_SERVICES, servicesInCommand } from "../lib/fix/service-guard.mjs";
import { classifyExit, TOOLS } from "../lib/fix/exit-codes.mjs";
import { restoreDecision, RESTORE_REQUIRED } from "../lib/fix/restore-policy.mjs";
import { assessResult, SCHEMA_V3 } from "../lib/fix/result-v3.mjs";
import { assessResult4, SCHEMA_V4 } from "../lib/fix/result-v4.mjs";
import { parseAgentPaste } from "../lib/fix/agent-result.mjs";
import { CATALOG, IDS, byId } from "../lib/fix/catalog.mjs";
import { canonicalJson, verifyBytes } from "../lib/integrity/manifest.mjs";
import { createMemoryStore } from "../lib/store/cas-store.mjs";
import { createChallengeService, verifySignedResult } from "../lib/integrity/signed-result.mjs";

const src = fs.readFileSync(PS, "utf8");
const code = src.replace(/<#[\s\S]*?#>/, "").replace(/^\s*#.*$/gm, ""); // comments out
const PWSH = [process.env.PWSH, "/opt/pwsh/pwsh", "pwsh"].filter(Boolean).find((p) => { try { return spawnSync(p, ["-NoProfile", "-Command", "1"], { env: { ...process.env, DOTNET_SYSTEM_GLOBALIZATION_INVARIANT: "1" } }).status === 0; } catch { return false; } });
const needPwsh = (t) => { if (PWSH) return false; if (process.env.VELODESK_REQUIRE_PWSH === "1") assert.fail("pwsh required but not found"); t.skip("no pwsh available: the PowerShell parity tests did not run"); return true; };
let outDir = null;
function runCore() {
  if (outDir) return outDir;
  outDir = fs.mkdtempSync(path.join(os.tmpdir(), "vd-agent-"));
  const r = spawnSync(PWSH, ["-NoProfile", "-File", "agent/endpoint/tests/Test-AgentCore.ps1", "-OutDir", outDir], { encoding: "utf8", env: { ...process.env, DOTNET_SYSTEM_GLOBALIZATION_INVARIANT: "1" } });
  assert.equal(r.status, 0, r.stdout + r.stderr); return outDir;
}
const readJson = (f) => JSON.parse(fs.readFileSync(path.join(outDir, f), "utf8"));

test("EA-01 the generated data block of the Agent equals what the server's own modules say (no drift), and every catalog command is fully mapped", () => {
  assert.equal(rebuild(src), src, "run: node tools/build-endpoint-agent.mjs");
  assert.deepEqual(catalogStepProblems(), []); assert.deepEqual(guardProblems(), []);
  for (const f of CATALOG) for (const s of stepsOf(f.cmd)) assert.ok(TOOLS.includes(toolOfStep(s)), s);
  assert.equal(toolOfStep("Invoke-Expression x"), null); assert.equal(toolOfStep("__proto__ x"), null); assert.equal(toolOfStep("constructor"), null); assert.equal(toolOfStep(""), null);
  assert.deepEqual(servicesInCommand("Stop-Service Spooler -Force; Start-Service Spooler"), ["Spooler", "Spooler"]);
  assert.deepEqual(Object.keys(GUARDED_SERVICES).sort(), CATALOG.filter((f) => servicesInCommand(f.cmd).length).map((f) => f.id).sort());
});
test("EA-02 static properties of the Agent: it uploads nothing, evaluates nothing, never touches the restore-point frequency limit, never auto-confirms, keeps the key non-exportable and does the guard in `finally`", () => {
  for (const [re, why] of [[/Invoke-RestMethod|Net\.WebClient|Start-BitsTransfer|\bcurl\b|\bwget\b|Net\.Sockets/i, "no network"], [/Invoke-Expression|\biex\b/i, "no Invoke-Expression"], [/SystemRestorePointCreationFrequency|SystemRestore\\|vssadmin/i, "restore-point limit untouched"],
    [/-AssumeYes|-Force:\$true.*Read-Host|\$Yes\b/i, "no auto-confirm"], [/AllowExport|AllowPlaintext|ExportPolicy\]::Allow/i, "key never exportable"], [/ExportParameters\(\s*\$true/i, "private parameters never exported"], [/DownloadString|DownloadFile|Add-Type/i, "no downloads or compiled code"]])
    assert.ok(!re.test(code), why);
  { // Phase 3: the only outbound traffic allowed is two read-only GETs of fixed public URLs, inside Get-VdWebCount; nothing is ever sent
    const calls = code.match(/Invoke-WebRequest[^\n;]*/g) || [];
    assert.equal(calls.length, 2, "exactly two probes");
    for (const c of calls) { assert.match(c, /-Uri 'https?:\/\/(www\.msftconnecttest\.com\/connecttest\.txt|www\.cloudflare\.com\/cdn-cgi\/trace)'/, c); assert.doesNotMatch(c, /-Method|-Body|-InFile|-Headers|-OutFile|-Credential|-WebSession/i, c); }
    const gw = code.indexOf("function Get-VdWebCount"), nx = code.indexOf("\nfunction ", gw + 10); assert.ok(code.lastIndexOf("Invoke-WebRequest") < (nx < 0 ? code.length : nx), "probes live only in Get-VdWebCount");
  }
  assert.match(code, /ExportPolicy=\[System\.Security\.Cryptography\.CngExportPolicies\]::None/); assert.match(code, /Type YES to run it/); assert.match(code, /finally\{/); assert.match(code, /Checkpoint-Computer/);
  assert.match(code, /if\(\$MyInvocation\.InvocationName -eq '\.'\)\{return\}/, "dot-sourcing runs nothing");
  assert.ok(code.indexOf("New-VdRestorePoint $Mode") < code.indexOf("Invoke-VdStep $st"), "the restore point comes BEFORE the first step");
  assert.ok(code.indexOf("Read-Host") < code.indexOf("New-VdRestorePoint $Mode"), "the person confirms before any restore point or change");
  assert.doesNotMatch(code, /RestoreRule\s*=\s*'log_override'/, "block is the default");
  assert.match(src, /\[ValidateSet\('block','log_override'\)\]\[string\]\$RestoreRule='block'/);
});
test("EA-03 the Phase 1 Agent and the sealed files are untouched by this station", () => {
  const seal = JSON.parse(fs.readFileSync("public/MANIFEST.json", "utf8")); const sha = (f) => crypto.createHash("sha256").update(fs.readFileSync(f)).digest("hex");
  assert.equal(sha("public/fix/VeloDesk-Agent.ps1"), seal.files["public/fix/VeloDesk-Agent.ps1"].sha256);
  assert.ok(!fs.existsSync("public/fix/VeloDesk-EndpointAgent.ps1"), "the new agent is not served by the site");
});
test("EA-03b the Phase 1 Agent confirms with a CASE-SENSITIVE YES (-cne), and the seal covers the file as it now is (owner decision 2026-11-23: PowerShell -ne is case-insensitive, so 'yes' used to run the command)", () => {
  const ps1 = fs.readFileSync("public/fix/VeloDesk-Agent.ps1", "utf8"); assert.match(ps1, /Read-Host 'Type YES to run it, anything else cancels'\)-cne 'YES'/); assert.doesNotMatch(ps1, /-ne 'YES'/);
  const seal = JSON.parse(fs.readFileSync("public/MANIFEST.json", "utf8")); assert.equal(seal.files["public/fix/VeloDesk-Agent.ps1"].sha256, crypto.createHash("sha256").update(fs.readFileSync("public/fix/VeloDesk-Agent.ps1")).digest("hex")); assert.ok(seal.version >= 2, "re-sealed: the version moved");
});
test("EA-04 canonical JSON: the Agent's PowerShell output is byte-identical to the server's canonicalJson for every shared vector", (t) => {
  if (needPwsh(t)) return; runCore();
  const vec = JSON.parse(fs.readFileSync("agent/endpoint/tests/vectors.json", "utf8")), got = readJson("canonical.json");
  for (const v of vec) { const row = got.find((g) => g.name === v.name); assert.ok(row, v.name); assert.equal(row.canonical, canonicalJson(v.value), v.name); }
  const lone = got.find((g) => g.name === "lone surrogates (constructed)"); assert.equal(lone.canonical, canonicalJson({ hi: "\ud800x", lo: "y\udc00", pair: "😀" }));
  assert.equal(got.length, vec.length + 1);
});
test("EA-05 decisions: exit classes, restore decisions and step tools computed by the Agent equal the server's over the whole grid", (t) => {
  if (needPwsh(t)) return; runCore(); const d = readJson("decisions.json"); let n = 0, n3 = 0; const statuses = new Set(), statuses3 = new Set();
  for (const r of d) {
    if (r.kind === "exit") { assert.equal(r.result, classifyExit(r.tool, r.code).class, JSON.stringify(r)); n++; }
    else if (r.kind === "restore") { const x = restoreDecision(r.fix, r.status, r.rule); assert.equal(r.proceed, x.proceed, JSON.stringify(r)); assert.equal(r.via, x.via || "", JSON.stringify(r)); n++; }
    else if (r.kind === "outcome") {
      const S = { none: [], ok: [{ tool: "sfc", exitCode: 0 }], reboot: [{ tool: "dism", exitCode: 3010 }], fail: [{ tool: "sfc", exitCode: 1 }], both: [{ tool: "dism", exitCode: 3010 }, { tool: "sfc", exitCode: 1 }] }, V = { none: [], good: [{ name: "Spooler", originalState: "running", finalState: "running", restartAttempted: true }], bad: [{ name: "Spooler", originalState: "running", finalState: "stopped", restartAttempted: true }], stoppedBefore: [{ name: "Spooler", originalState: "stopped", finalState: "stopped", restartAttempted: false }] };
      const a = assessResult({ schema: SCHEMA_V3, mode: "printer", outcome: "completed", changesApplied: true, steps: S[r.steps], restorePoint: { status: "created", at: 1 }, services: V[r.services] });
      assert.equal(r.result, r.state === "interrupted" ? "interrupted" : a.derived, JSON.stringify(r)); n++;
    }
    else if (r.kind === "status") { // Phase 2: the Agent's own unified status equals the SERVER's derived status over the whole grid
      const S = { none: [], ok: [{ tool: "sfc", exitCode: 0 }], reboot: [{ tool: "dism", exitCode: 3010 }], fail: [{ tool: "sfc", exitCode: 1 }], psok: [{ tool: "powershell", exitCode: 0 }], psfail: [{ tool: "powershell", exitCode: 1 }], both: [{ tool: "dism", exitCode: 3010 }, { tool: "sfc", exitCode: 1 }] };
      const V = { none: [], good: [{ name: "Spooler", originalState: "running", finalState: "running", restartAttempted: true }], bad: [{ name: "Spooler", originalState: "running", finalState: "stopped", restartAttempted: false }], startOk: [{ name: "Spooler", originalState: "stopped", finalState: "running", restartAttempted: true }], startFail: [{ name: "Spooler", originalState: "stopped", finalState: "stopped", restartAttempted: true }] };
      const VF = { none: [], prog: [{ check: "temp_cleanup", before: 12, after: 3 }], noprog: [{ check: "temp_cleanup", before: 12, after: 12 }], zero: [{ check: "temp_cleanup", before: 0, after: 0 }] };
      const a = assessResult4({ schema: SCHEMA_V4, mode: r.mode, status: r.state === "interrupted" ? "interrupted" : "failed", adminRun: true, command: byId[r.mode].cmd, changesApplied: S[r.steps].length > 0, steps: S[r.steps], restorePoint: { status: "created", at: 1 }, services: V[r.services], verification: VF[r.verification], after: [] });
      assert.ok(a.derived, JSON.stringify(a)); assert.equal(r.result, a.derived, JSON.stringify(r)); n++; statuses.add(r.result);
    }
    else if (r.kind === "status3") { // Phase 3: Agent mirror vs the SERVER over every measured mode; the inputs travel inside the record
      const a = assessResult4({ schema: SCHEMA_V4, mode: r.mode, status: r.state === "interrupted" ? "interrupted" : "failed", adminRun: true, command: byId[r.mode].cmd, changesApplied: (r.inSteps || []).length > 0, steps: r.inSteps || [], restorePoint: { status: "created", at: 1 }, services: r.inServices || [], verification: r.inVerification || [], after: [] });
      assert.ok(a.derived, JSON.stringify([a, r])); assert.equal(r.result, a.derived, JSON.stringify(r)); n3++; statuses3.add(r.result);
    }
    else if (r.kind === "procexit") { assert.equal(r.result, { completed: 0, error: 1, cancelled: 2, needs_admin: 3, blocked_restore_point: 4, needs_reboot: 5, interrupted: 6 }[r.outcome] ?? 1, JSON.stringify(r)); n++; }
    else if (r.kind === "tool") { assert.equal(r.result, toolOfStep(r.step) || "", r.step); n++; }
  }
  assert.ok(n === 56 + 90 + 15 + 60 + 8 + 210, "grid size " + n); assert.ok(n3 > 1500, "phase 3 grid size " + n3); for (const w of ["success", "partial", "failed", "inconclusive", "interrupted"]) assert.ok(statuses3.has(w), "phase 3 non-vacuity: " + w); for (const w of ["success", "partial", "failed", "inconclusive", "interrupted"]) assert.ok(statuses.has(w), "non-vacuity: the grid reaches " + w); assert.ok(d.some((r) => r.kind === "restore" && r.proceed), "non-vacuity"); assert.ok(d.some((r) => r.kind === "exit" && r.result === "needs_reboot"));
});
test("EA-06 signatures: results signed by the Agent's own functions verify with the server's verifier (P1363, canonical), the public key PEM is accepted, and the contract assessment agrees", async (t) => {
  if (needPwsh(t)) return; runCore();
  const pem = fs.readFileSync(path.join(outDir, "pub.pem"), "utf8"); assert.ok(crypto.createPublicKey(pem).asymmetricKeyDetails.namedCurve === "prime256v1");
  const want = { ok: ["inconclusive", true], reboot: ["inconclusive", true], blocked: ["blocked", true], override: ["inconclusive", false], svc: ["inconclusive", true], cancelled: ["cancelled", true], slowok: ["success", true], slowpartial: ["partial", true], slowover: ["failed", false] };
  for (const [name, [status, ok]] of Object.entries(want)) {
    const raw = readJson(`signed-${name}.json`); const { sig, ...rest } = raw;
    assert.equal(fs.readFileSync(path.join(outDir, `signed-${name}.json`), "utf8"), canonicalJson(raw), name + ": the file itself is canonical");
    assert.equal(verifyBytes(canonicalJson(rest), sig, pem), true, name + ": signature verifies"); assert.equal(sig.length, 86);
    const mut = { ...rest, changesApplied: !rest.changesApplied }; assert.equal(verifyBytes(canonicalJson(mut), sig, pem), false, name + ": any field change breaks it");
    assert.equal(raw.schema, SCHEMA_V4); const p = parseAgentPaste(JSON.stringify(raw)); assert.equal(p.ok, true, name + JSON.stringify(p.errors));
    const a = assessResult4(raw, { rule: "block" }); assert.equal(a.ok, ok, name + JSON.stringify(a)); if (ok) assert.equal(a.status, status, name + " " + a.status); else assert.notEqual(a.status, "success", name + ": an inconsistent result is never a success"); if (!ok && name === "slowover") assert.equal(a.status, status);
  }
  { const r = readJson("signed-resigned.json"), { sig, ...rest } = r; assert.equal(Object.keys(rest).includes("sig"), false); assert.equal(verifyBytes(canonicalJson(rest), sig, pem), true, "re-signing replaces the signature"); }
  assert.equal(assessResult4(readJson("signed-override.json"), { rule: "log_override" }).ok, true, "the same signed result is fine ONLY under a signed override rule");
  const raw = readJson("signed-ok.json"), store = createMemoryStore(), challenges = createChallengeService({ store });
  const nonce = (await challenges.issue({ deviceId: raw.deviceId, runId: raw.runId, fixId: "sfc" })).nonce; // the real server flow needs the server's nonce inside the signed bytes: re-sign with node to prove the verifier path
  const k = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" }), { signResult } = await import("../lib/integrity/signed-result.mjs");
  const s2 = signResult({ ...raw, nonce }, k.privateKey.export({ type: "pkcs8", format: "pem" }));
  assert.equal((await verifySignedResult(s2, { devicePublicKeyPem: k.publicKey.export({ type: "spki", format: "pem" }), challenges, expect: { deviceId: raw.deviceId, runId: raw.runId, fixId: "sfc" } })).ok, true);
});
test("EA-07 tools/verify-agent-result.mjs accepts a genuine Agent result and refuses a tampered one, a wrong key and an inconsistent assessment", (t) => {
  if (needPwsh(t)) return; runCore(); const run = (...a) => spawnSync("node", ["tools/verify-agent-result.mjs", ...a], { encoding: "utf8" });
  const f = (n) => path.join(outDir, n), pem = f("pub.pem");
  const ok = run(f("signed-ok.json"), pem); assert.equal(ok.status, 0, ok.stderr); assert.match(ok.stdout, /^OK signature valid; mode=sfc schema=4 originalStatus=inconclusive unifiedStatus=inconclusive proven=false/);
  const win = run(f("signed-slowok.json"), pem); assert.equal(win.status, 0, win.stderr); assert.match(win.stdout, /unifiedStatus=success proven=true/);
  const part = run(f("signed-slowpartial.json"), pem, "--expect-status", "partial"); assert.equal(part.status, 0, part.stderr);
  const over = run(f("signed-slowover.json"), pem); assert.equal(over.status, 1, "a success claimed without verification is refused by the assessment"); assert.match(over.stderr, /status_overstated/);
  assert.equal(run(f("signed-ok.json"), pem, "--expect-status", "error").status, 1, "a status mismatch fails");
  const tampered = JSON.parse(fs.readFileSync(f("signed-ok.json"), "utf8")); tampered.changesApplied = false; fs.writeFileSync(f("tampered.json"), canonicalJson(tampered)); assert.equal(run(f("tampered.json"), pem).status, 1);
  const other = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" }).publicKey.export({ type: "spki", format: "pem" }); fs.writeFileSync(f("other.pem"), other); assert.equal(run(f("signed-ok.json"), f("other.pem")).status, 1);
  assert.equal(run(f("signed-override.json"), pem, "--rule", "block").status, 1, "an override without the signed rule fails the assessment"); assert.equal(run(f("signed-override.json"), pem, "--rule", "log_override").status, 0);
  fs.writeFileSync(f("pretty.json"), JSON.stringify(JSON.parse(fs.readFileSync(f("signed-ok.json"), "utf8")), null, 2)); assert.equal(run(f("pretty.json"), pem).status, 1, "a non-canonical file is refused");
  assert.equal(run(f("signed-blocked.json"), pem, "--require-restore-evidence").status, 0); assert.equal(run(f("signed-cancelled.json"), pem, "--require-restore-evidence").status, 1, "not_attempted is no restore evidence");
});
test("EA-08 the workflow follows the standing CI rules: windows-2025, every action pinned to a full SHA, timeout-minutes on every job, contents: read, npm cache, no deployment", () => {
  const y = fs.readFileSync(".github/workflows/endpoint-agent.yml", "utf8").replace(/\s+#.*$/gm, "").replace(/^#.*$/gm, ""); // comments are not configuration
  assert.match(y, /runs-on: windows-2025/); assert.doesNotMatch(y, /windows-latest|windows-2022|ubuntu|macos/);
  for (const m of y.matchAll(/uses:\s*(\S+)/g)) assert.match(m[1], /^[\w.-]+\/[\w.-]+@[0-9a-f]{40}$/, m[1]);
  assert.equal((y.match(/timeout-minutes:/g) || []).length, (y.match(/^\s{2}[\w-]+:\s*\n\s{4}runs-on:/gm) || []).length); assert.match(y, /^permissions:\s*\n\s+contents: read/m); assert.match(y, /cache: npm/);
  assert.doesNotMatch(y, /secrets\.|netlify|deploy|contents:\s*write|id-token/i); assert.match(y, /persist-credentials: false/);
});
