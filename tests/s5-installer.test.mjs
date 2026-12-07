/* S5: installer / ACL / Task Scheduler PLAN. Logic only, under PowerShell 7 on Linux. The Windows actions (icacls, Register-ScheduledTask, running as SYSTEM) were NOT executed on Windows. */
import test from "node:test"; import assert from "node:assert/strict"; import fs from "node:fs"; import os from "node:os"; import path from "node:path"; import { spawnSync } from "node:child_process"; import { fileURLToPath } from "node:url";
const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url))), DRV = path.join(ROOT, "agent/device/tests/Drive-Installer.ps1"), INST = path.join(ROOT, "agent/device/Install-VeloDeskDeviceAgent.ps1");
import { PWSH } from "./helpers/ps-host.mjs";
if (!PWSH && process.env.VELODESK_REQUIRE_PWSH) throw new Error("VELODESK_REQUIRE_PWSH is set but pwsh 7 was not found");
const T = (n, fn) => test(n, { skip: PWSH ? false : "pwsh 7 not available: installer logic NOT verified" }, fn);
function drive(c) { const d = fs.mkdtempSync(path.join(os.tmpdir(), "vd-inst-")), f = path.join(d, "c.json"); fs.writeFileSync(f, JSON.stringify(c)); const r = spawnSync(PWSH, ["-NoProfile", "-File", DRV, "-CasePath", f], { encoding: "utf8", env: { ...process.env, DOTNET_SYSTEM_GLOBALIZATION_INVARIANT: "1" } }); assert.equal(r.status, 0, r.stderr + r.stdout); return JSON.parse(r.stdout); }
const SYS = "S-1-5-18", ADM = "S-1-5-32-544";

T("S5-N1 install paths: only absolute local non-user-writable paths are accepted (a SYSTEM task must never run a script a standard user can replace)", () => {
  const good = ["C:\\Program Files\\VeloDesk\\DeviceAgent", "C:\\ProgramData\\VeloDesk\\device", "C:\\Program Files (x86)\\VeloDesk"];
  const bad = ["D:\\Tools\\VeloDesk", "C:\\Tools\\VeloDesk", "C:\\Program Files", "C:\\ProgramData", "C:\\Program Files Evil\\x", "C:\\Windows\\System32\\x", "", "relative\\dir", "C:\\Users\\bob\\agent", "C:\\Users\\Public\\x", "C:\\Windows\\Temp\\agent", "C:\\Data\\..\\Users\\x", "\\\\server\\share\\agent", "C:\\ProgramData\\Foo\\AppData\\x", "C:\\Program Files\\a|b", "C:\\Users", "/home/x"];
  const r = drive({ op: "paths", paths: [...good, ...bad] }).results; good.forEach((p, i) => assert.equal(r[i].problem, null, p)); bad.forEach((p, i) => assert.notEqual(r[good.length + i].problem, null, JSON.stringify(p)));
});

T("S5-N2 ACL check: SYSTEM + Administrators only; Users, Everyone, Authenticated Users, a random SID or a missing SYSTEM all fail", () => {
  const sets = [[SYS, ADM], [SYS], ["S-1-5-32-545"], [SYS, ADM, "S-1-1-0"], [SYS, "S-1-5-11"], [ADM], ["S-1-5-21-1-2-3-1001"], []];
  const r = drive({ op: "acl", sets }).results; assert.deepEqual(r.map((x) => x.problem === null), [true, true, false, false, false, false, false, false]); assert.equal(r[5].problem, "system_missing");
});

T("S5-N3 plan: locked-down ACL with inheritance removed; two tasks as SYSTEM, no overlap, time-limited; no Bypass, no secrets, no tokens or keys in the plan", () => {
  const p = drive({ op: "plan" }).plan; assert.equal(p.ok, true);
  assert.deepEqual(p.acl.grants.map((g) => g.sid).sort(), [ADM, SYS].sort()); assert.equal(p.acl.inheritance, "removed");
  assert.equal(p.tasks.length, 2); for (const t of p.tasks) { assert.equal(t.principal.sid, SYS); assert.equal(t.settings.multipleInstances, "IgnoreNew"); assert.ok(t.settings.executionTimeLimitMinutes <= 10); assert.ok(!/Bypass|Unrestricted|iex|Invoke-Expression/i.test(t.arguments), t.arguments); assert.match(t.arguments, /-NoProfile -NonInteractive/); assert.ok(t.arguments.includes(p.agentPath) && t.arguments.includes(p.configPath)); assert.ok(!/token|key|secret/i.test(t.arguments.replace(/-KeyName/g, ""))); }
  assert.ok(p.tasks.some((t) => /-Mode run-once/.test(t.arguments) && t.trigger.everyMinutes === 1)); assert.ok(p.tasks.some((t) => /-Mode update/.test(t.arguments) && t.trigger.kind === "daily"));
  assert.equal(drive({ op: "plan", install: "C:\\Users\\bob\\a", data: "C:\\ProgramData\\v" }).plan.ok, false); assert.equal(drive({ op: "plan", install: "C:\\Program Files\\v", data: "C:\\Program Files\\v\\" }).plan.reason, "install_and_data_must_differ");
});

test("S5-N4 static: the installer applies the ACL BEFORE copying files, reads it back, verifies the hash first, self-tests before registering tasks, never disables TLS/policy, and never touches the old Agent", () => {
  const s = fs.readFileSync(INST, "utf8"), at = (re) => s.search(re);
  assert.ok(at(/Set-VdLockedAcl \$plan\.installDir/) > 0 && at(/Set-VdLockedAcl \$plan\.installDir/) < at(/WriteAllBytes\(\$plan\.agentPath/), "ACL before any file is written");
  assert.ok(at(/Get-Sha256HexOfBytes \$agentBytes\) -cne/) < at(/Set-VdLockedAcl \$plan\.installDir/), "hash check before anything is written"); assert.ok(at(/-Mode self-test/) < at(/Register-ScheduledTask -TaskName \$t\.name/), "self-test before registering");
  assert.match(s, /Get-Acl -LiteralPath/); assert.match(s, /\/inheritance:r/); assert.ok(!/ExecutionPolicy\s+Bypass|ServerCertificateValidation|Invoke-Expression|\biex\b/i.test(s)); assert.ok(!/VeloDesk-EndpointAgent/.test(s), "the old Agent is not referenced, so it cannot be changed"); assert.match(s, /refused: run from an elevated session/);
  assert.match(s, /Remove-Item[^\n]*RemoveData|if\(\$RemoveData\)/, "data is only removed on explicit request");
});

T("S5-N5 ACL check also requires inheritance removed and a trusted owner (an owner can rewrite any ACL)", () => {
  const C = [[[SYS, ADM], true, ADM, null], [[SYS, ADM], false, ADM, "inheritance_not_removed"], [[SYS, ADM], true, "S-1-5-21-1-2-3-1001", "unexpected_owner:S-1-5-21-1-2-3-1001"], [[SYS, ADM], true, SYS, null], [[SYS, ADM], true, "S-1-5-32-545", "unexpected_owner:S-1-5-32-545"]];
  const r = drive({ op: "acl2", cases: C.map(([sids, protectedAcl, owner]) => ({ sids, protected: protectedAcl, owner })) }).results; C.forEach(([, , , want], i) => assert.equal(r[i].problem, want, String(i)));
});

T("S5-N6 installer version policy: no version / below the machine's floor / downgrade of what is installed are refused; the version is read from the file's own $AgentVersion line only", () => {
  const C = [[6, 5, 5, null], [5, 5, 5, null], [4, 5, 0, "below_version_floor"], [5, 0, 6, "downgrade_refused"], [-1, 0, 0, "source_has_no_version"], [6, 0, 0, null]];
  const out = drive({ op: "version", cases: C.map(([source, floor, installed]) => ({ source, floor, installed })), sources: ["$AgentVersion=7\n", "$AgentVersion = 12  \n", "# $AgentVersion=9\n", "x\n$AgentVersion=abc\n", "$AgentVersionX=3\n"] });
  C.forEach(([, , , want], i) => assert.equal(out.results[i].problem, want, String(i))); assert.deepEqual(out.parsed, [7, 12, -1, -1, -1]);
});

test("S5-N7 static (installer): the enrolment token is never a command-line argument or plain parameter, is wiped in finally and on failure, hashes cover agent AND config, bytes are read once, failures roll back", () => {
  const s = fs.readFileSync(INST, "utf8"), code = s.replace(/<#[\s\S]*?#>/g, "").replace(/#.*$/gm, "");
  assert.ok(!/\[string\]\$EnrollmentToken\b/.test(s), "no plain-string token parameter"); assert.match(s, /\[securestring\]\$EnrollmentTokenSecure/); assert.ok(!/-EnrollmentToken\s+\$/.test(s) && !/-EnrollmentToken\b[^S]/.test(code), "the task arguments carry no token");
  assert.match(s, /finally\{[^\n]*Clear-SecretFile \$tokenFile/); assert.match(s, /Clear-SecretFile \$tokenFile\s*\}catch\{[^}]*WARNING: the enrolment token file may still exist/); assert.match(s, /the enrolment token file could not be removed/);
  assert.match(s, /ExpectedConfigSha256/); assert.match(s, /Get-FileBytesOnce \$AgentSource/); assert.match(s, /WriteAllBytes\(\$plan\.agentPath,\$agentBytes\)/); assert.ok(!/Copy-Item -LiteralPath \$AgentSource|Copy-Item -LiteralPath \$ConfigSource/.test(s), "no copy from the (possibly user-writable) source after hashing");
  assert.match(s, /\.install-backup/); assert.match(s, /roll back to what was installed before/); assert.match(s, /\/setowner/); assert.match(s, /Test-NoReparsePointInPath/); assert.match(s, /Assert-VdTreeAcl \$plan\.installDir/);
  assert.ok(s.search(/Test-VdVersionAllowed \(Get-VdSourceVersion/) < s.search(/Set-VdLockedAcl \$plan\.installDir/), "version policy before anything is written");
});

test("S5-N8 static (agent): update uses File.Replace + health check + rollback, floor raised before the swap, token read from a protected file and wiped, single-instance lock in both modes, no token parameter use in the installer's tasks", () => {
  const a = fs.readFileSync(path.join(ROOT, "agent/device/VeloDesk-DeviceAgent.ps1"), "utf8");
  assert.match(a, /\[System\.IO\.File\]::Replace\(\$stage,\$ScriptPath,\$prev,\$true\)/); assert.ok(a.search(/version-floor\.txt'\) -Value/) < a.search(/File\]::Replace/), "floor before swap"); assert.match(a, /health_check_failed_rolled_back/); assert.match(a, /rollback_failed/);
  assert.match(a, /Get-VdEnrollmentToken \$StateDir ''/); assert.match(a, /Enter-VdLock \$StateDir 30000/); assert.match(a, /Enter-VdLock \$StateDir 0/); assert.match(a, /Invoke-VdHealthGate \$dir \$ScriptPath/); assert.match(a, /Clear-VdPendingHealth \$dir/);
});

test("S5-N9 static (installer): repetition has an explicit duration (PS 5.1 needs it); a failed upgrade removes only tasks THIS run created", () => {
  const s = fs.readFileSync(INST, "utf8"); assert.match(s, /-RepetitionInterval \(New-TimeSpan -Minutes \$t\.trigger\.everyMinutes\) -RepetitionDuration/);
  assert.ok(s.search(/\$preTasks=@\(\)/) < s.search(/Set-VdLockedAcl \$plan\.installDir/), "pre-existing tasks are recorded before anything changes"); assert.match(s, /if\(\$preTasks -contains \$t\)\{continue\}/);
});
