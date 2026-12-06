/* S5: installer / ACL / Task Scheduler PLAN. Logic only, under PowerShell 7 on Linux. The Windows actions (icacls, Register-ScheduledTask, running as SYSTEM) were NOT executed on Windows. */
import test from "node:test"; import assert from "node:assert/strict"; import fs from "node:fs"; import os from "node:os"; import path from "node:path"; import { spawnSync } from "node:child_process"; import { fileURLToPath } from "node:url";
const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url))), DRV = path.join(ROOT, "agent/device/tests/Drive-Installer.ps1"), INST = path.join(ROOT, "agent/device/Install-VeloDeskDeviceAgent.ps1");
const PWSH = (() => { for (const c of ["pwsh", "/tmp/pwsh/pwsh"]) { const r = spawnSync(c, ["-NoProfile", "-Command", "$PSVersionTable.PSVersion.Major"], { encoding: "utf8" }); if (r.status === 0 && Number(r.stdout.trim()) >= 7) return c; } return null; })();
if (!PWSH && process.env.VELODESK_REQUIRE_PWSH) throw new Error("VELODESK_REQUIRE_PWSH is set but pwsh 7 was not found");
const T = (n, fn) => test(n, { skip: PWSH ? false : "pwsh 7 not available: installer logic NOT verified" }, fn);
function drive(c) { const d = fs.mkdtempSync(path.join(os.tmpdir(), "vd-inst-")), f = path.join(d, "c.json"); fs.writeFileSync(f, JSON.stringify(c)); const r = spawnSync(PWSH, ["-NoProfile", "-File", DRV, "-CasePath", f], { encoding: "utf8", env: { ...process.env, DOTNET_SYSTEM_GLOBALIZATION_INVARIANT: "1" } }); assert.equal(r.status, 0, r.stderr + r.stdout); return JSON.parse(r.stdout); }
const SYS = "S-1-5-18", ADM = "S-1-5-32-544";

T("S5-N1 install paths: only absolute local non-user-writable paths are accepted (a SYSTEM task must never run a script a standard user can replace)", () => {
  const good = ["C:\\Program Files\\VeloDesk\\DeviceAgent", "C:\\ProgramData\\VeloDesk\\device", "D:\\Tools\\VeloDesk"];
  const bad = ["", "relative\\dir", "C:\\Users\\bob\\agent", "C:\\Users\\Public\\x", "C:\\Windows\\Temp\\agent", "C:\\Data\\..\\Users\\x", "\\\\server\\share\\agent", "C:\\ProgramData\\Foo\\AppData\\x", "C:\\Program Files\\a|b", "C:\\Users", "/home/x"];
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
  assert.ok(at(/Set-VdLockedAcl \$plan\.installDir/) > 0 && at(/Set-VdLockedAcl \$plan\.installDir/) < at(/Copy-Item -LiteralPath \$AgentSource/), "ACL before copy");
  assert.ok(at(/Get-Sha256HexOfFile \$AgentSource\) -cne/) < at(/Set-VdLockedAcl \$plan\.installDir/), "hash check before anything is written"); assert.ok(at(/-Mode self-test/) < at(/Register-ScheduledTask -TaskName \$t\.name/), "self-test before registering");
  assert.match(s, /Get-Acl -LiteralPath/); assert.match(s, /\/inheritance:r/); assert.ok(!/ExecutionPolicy\s+Bypass|ServerCertificateValidation|Invoke-Expression|\biex\b/i.test(s)); assert.ok(!/VeloDesk-EndpointAgent/.test(s), "the old Agent is not referenced, so it cannot be changed"); assert.match(s, /refused: run from an elevated session/);
  assert.match(s, /Remove-Item[^\n]*RemoveData|if\(\$RemoveData\)/, "data is only removed on explicit request");
});
