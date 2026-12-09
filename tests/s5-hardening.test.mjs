/* S5 hardening (design: docs/design/S5-hardening-R12-R13-R19.md). Linux evidence: PowerShell 7 logic tests + Node platform tests. NOT Windows evidence (see s5 Windows runners for that). */
import test from "node:test"; import assert from "node:assert/strict"; import crypto from "node:crypto"; import fs from "node:fs"; import os from "node:os"; import path from "node:path"; import { spawnSync } from "node:child_process"; import { fileURLToPath } from "node:url";
import { PWSH } from "./helpers/ps-host.mjs"; import { newDeviceKey } from "../lib/integrity/signed-result.mjs"; import { world, T as TENANT } from "./helpers/attack-world.mjs";
const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url))), DRV = path.join(ROOT, "agent/device/tests/Drive-DeviceAgent.ps1");
const P = (n, fn) => test(n, { skip: PWSH ? false : "pwsh 7 not available: NOT verified" }, fn);
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "vd-hard-")), hex = (n) => crypto.randomBytes(n).toString("hex");
function drive(c) { const d = tmp(), f = path.join(d, "case.json"); fs.writeFileSync(f, JSON.stringify({ dir: d, ...c })); const r = spawnSync(PWSH, ["-NoProfile", "-File", DRV, "-CasePath", f], { encoding: "utf8", env: { ...process.env, DOTNET_SYSTEM_GLOBALIZATION_INVARIANT: "1" } }); if (r.status !== 0) throw new Error("driver failed: " + r.stderr + r.stdout); return JSON.parse(r.stdout); }

const DEV = "dv_" + hex(16), OTHER = "dv_" + hex(16);
P("S5-R19a deviceId is optional in the config: the effective id is the config value, else the stored one; both and different are refused; neither means not_enrolled", () => {
  const C = [{ cfgDeviceId: DEV, stateFile: null }, { cfgDeviceId: "", stateFile: DEV }, { cfgDeviceId: null, stateFile: DEV }, { cfgDeviceId: DEV, stateFile: DEV }, { cfgDeviceId: DEV, stateFile: OTHER }, { cfgDeviceId: null, stateFile: null }, { cfgDeviceId: null, stateFile: "garbage" }, { cfgDeviceId: null, stateFile: DEV + "\n../x" }];
  const r = drive({ op: "devid", cases: C }).results, W = [[true, DEV], [true, DEV], [true, DEV], [true, DEV], [false, "device_id_mismatch"], [false, "not_enrolled"], [false, "bad_device_state"], [false, "bad_device_state"]];
  W.forEach(([ok, v], i) => { assert.equal(r[i].ok, ok, JSON.stringify(C[i])); assert.equal(ok ? r[i].id : r[i].reason, v, JSON.stringify(C[i])); });
});
P("S5-R19b the config accepts a missing deviceId but still refuses a malformed one", () => {
  const k = newDeviceKey(), good = { platformUrl: "https://platform.example", tenantId: "acme-corp", execKeys: { x1: k.publicKeyPem }, releaseKeys: { r1: k.publicKeyPem }, version: 1 };
  const r = drive({ op: "config", cases: [good, { ...good, deviceId: DEV }, { ...good, deviceId: "" }, { ...good, deviceId: "x" }, { ...good, deviceId: "dv_ZZ" }] }).results.map((x) => x.problem);
  assert.deepEqual(r, [null, null, null, "bad_device", "bad_device"]);
});
P("S5-R19c the device id is stored through a temp file and only if well formed (no temp file left behind)", () => {
  const r = drive({ op: "savedev", ids: [DEV, "nope", DEV + "x", OTHER] }).results;
  assert.deepEqual(r.map((x) => x.saved), [true, false, false, true]); assert.equal(r[0].stored, DEV); assert.equal(r[1].stored, DEV, "a bad id must not overwrite the good one"); assert.equal(r[3].stored, OTHER); assert.ok(r.every((x) => !x.leftover));
});
test("S5-R13a revokeEnrollmentToken: a live token is killed at once, audited without the secret; used, unknown, foreign-tenant and malformed tokens are refused", async () => {
  const w = await world(), t1 = (await w.devices.issueEnrollmentToken({ tenantId: TENANT, deviceClass: "managed", actor: "admin:setup" })).token, t2 = (await w.devices.issueEnrollmentToken({ tenantId: TENANT, deviceClass: "managed", actor: "admin:setup" })).token;
  assert.equal((await w.devices.revokeEnrollmentToken({ tenantId: TENANT, token: t1, actor: "admin:setup" })).ok, true);
  assert.equal((await w.devices.revokeEnrollmentToken({ tenantId: TENANT, token: t1, actor: "admin:setup" })).reason, "already_used");
  await w.devices.addAllowList({ tenantId: TENANT, hostnames: ["pc-r13"], actor: "admin:setup" }); const k = newDeviceKey();
  const en = await w.devices.enroll({ token: t1, publicKeyPem: k.publicKeyPem, keyStorage: "software", hostname: "pc-r13", osBuild: "26100", ip: "127.0.0.1" }); assert.equal(en.ok, false, "a revoked token enrols nothing");
  assert.equal((await w.devices.revokeEnrollmentToken({ tenantId: "other-co", token: t2, actor: "admin:setup" })).ok, false); assert.equal((await w.devices.revokeEnrollmentToken({ tenantId: TENANT, token: "x".repeat(43), actor: "admin:setup" })).ok, false); assert.equal((await w.devices.revokeEnrollmentToken({ tenantId: TENANT, token: "short", actor: "admin:setup" })).ok, false);
  const audit = JSON.stringify(w.chain.entries ? await w.chain.entries() : []); assert.ok(!audit.includes(t1) && !audit.includes(t2), "no token value in the audit");
});

const LDRV = path.join(ROOT, "agent/device/tests/Drive-Launcher.ps1");
function drivel(c) { const d = tmp(), f = path.join(d, "case.json"); fs.writeFileSync(f, JSON.stringify({ dir: d, ...c })); const r = spawnSync(PWSH, ["-NoProfile", "-File", LDRV, "-CasePath", f], { encoding: "utf8", env: { ...process.env, DOTNET_SYSTEM_GLOBALIZATION_INVARIANT: "1" } }); if (r.status !== 0) throw new Error("driver failed: " + r.stderr + r.stdout); return JSON.parse(r.stdout); }
const GOOD_OLD = "# old agent\nWrite-Output 'old'\n", GOOD_NEW = "# new agent\nWrite-Output 'new'\n", BROKEN = "# broken\nfunction x { \n}}} (\n";
P("S5-R12a crash loop: after an update the 4th run-once start without proof of health restores the previous agent through the Launcher (the Agent is not involved); the marker is removed; no temp files remain", () => {
  const r = drivel({ op: "checks", mode: "run-once", agent: GOOD_NEW, prev: GOOD_OLD, marker: "2 0", times: 5 }); const v = r.results.map((x) => x.verdict);
  assert.deepEqual(v.slice(0, 3), ["ok", "ok", "ok"]); assert.equal(v[3], "rolled_back_crash_loop"); assert.equal(r.results[3].agent, GOOD_OLD); assert.equal(r.results[3].marker, null); assert.equal(v[4], "ok", "after the rollback there is no marker to count"); assert.ok(r.results.every((x) => x.leftovers === 0)); assert.match(r.log, /launcher: rolled_back \(crash_loop\)/);
});
P("S5-R12b the update mode never counts starts (it must stay able to fetch a fix), and no marker means nothing to roll back", () => {
  const u = drivel({ op: "checks", mode: "update", agent: GOOD_NEW, prev: GOOD_OLD, marker: "2 3", times: 3 }); assert.ok(u.results.every((x) => x.verdict === "ok" && x.agent === GOOD_NEW)); assert.equal(u.results[0].marker, "2 3");
  const n = drivel({ op: "checks", mode: "run-once", agent: GOOD_NEW, prev: GOOD_OLD, marker: null, times: 6 }); assert.ok(n.results.every((x) => x.verdict === "ok" && x.agent === GOOD_NEW));
});
P("S5-R12c an agent that does not parse (corrupt/torn file, a release that slipped through) is restored from the previous version BEFORE it is started", () => {
  for (const mode of ["run-once", "update"]) { const r = drivel({ op: "checks", mode, agent: BROKEN, prev: GOOD_OLD, marker: null, times: 2 }); assert.equal(r.results[0].verdict, "rolled_back_unparsable", mode); assert.equal(r.results[0].agent, GOOD_OLD); assert.equal(r.results[1].verdict, "ok"); assert.match(r.log, /rolled_back \(unparsable\)/); }
});
P("S5-R12d what cannot be recovered is reported explicitly and nothing is overwritten: no previous version, a broken previous version, missing agent, damaged marker with no previous", () => {
  let r = drivel({ op: "checks", mode: "run-once", agent: BROKEN, prev: null, marker: null, times: 1 }); assert.equal(r.results[0].verdict, "unrecoverable:no_previous"); assert.equal(r.results[0].agent, BROKEN);
  r = drivel({ op: "checks", mode: "run-once", agent: BROKEN, prev: BROKEN, marker: null, times: 1 }); assert.equal(r.results[0].verdict, "unrecoverable:previous_unparsable"); assert.equal(r.results[0].agent, BROKEN);
  r = drivel({ op: "checks", mode: "run-once", agent: null, prev: GOOD_OLD, marker: null, times: 1 }); assert.equal(r.results[0].verdict, "unrecoverable:agent_missing");
  r = drivel({ op: "checks", mode: "run-once", agent: GOOD_NEW, prev: BROKEN, marker: "2 3", times: 1 }); assert.equal(r.results[0].verdict, "unrecoverable:previous_unparsable"); assert.equal(r.results[0].agent, GOOD_NEW, "a broken previous version is never copied over the running one"); assert.equal(r.results[0].marker, null);
  r = drivel({ op: "checks", mode: "run-once", agent: GOOD_NEW, prev: GOOD_OLD, marker: "garbage", times: 1 }); assert.equal(r.results[0].verdict, "rolled_back_crash_loop", "a damaged marker counts as exceeded (fail toward the known-good file)");
});
test("S5-R12e the Launcher has no network, token or key code and is what the tasks run (the Agent is its child process)", () => {
  const s = fs.readFileSync(path.join(ROOT, "agent/device/VeloDesk-DeviceLauncher.ps1"), "utf8").replace(/<#[\s\S]*?#>/, "");
  assert.ok(!/Invoke-RestMethod|Invoke-WebRequest|HttpWebRequest|Send-VdHttp|enroll\.token|CngKey|ECDsa|Get-DeviceKey/i.test(s), "no network, token or key handling in the Launcher"); assert.match(s, /& \$ps -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File \$AgentPath/);
});
const INST = path.join(ROOT, "agent/device/Install-VeloDeskDeviceAgent.ps1"), IDRV = path.join(ROOT, "agent/device/tests/Drive-Installer.ps1");
P("S5-R12f the installer plan: both tasks run the Launcher (not the Agent) with the Agent and config paths as arguments; the Launcher lives in the locked install directory", () => {
  const d = tmp(), f = path.join(d, "c.json"); fs.writeFileSync(f, JSON.stringify({ op: "plan" })); const r = spawnSync(PWSH, ["-NoProfile", "-File", IDRV, "-CasePath", f], { encoding: "utf8", env: { ...process.env, DOTNET_SYSTEM_GLOBALIZATION_INVARIANT: "1" } }); const p = JSON.parse(r.stdout).plan;
  assert.ok(p.launcherPath.toLowerCase().startsWith(p.installDir.toLowerCase()) && p.launcherPath.endsWith("VeloDesk-DeviceLauncher.ps1"));
  for (const t of p.tasks) { assert.ok(t.arguments.includes('-File "' + p.launcherPath + '"'), t.arguments); assert.ok(t.arguments.includes('-AgentPath "' + p.agentPath + '"') && t.arguments.includes('-ConfigPath "' + p.configPath + '"')); assert.ok(!t.arguments.includes('-File "' + p.agentPath + '"'), "the task must not run the Agent directly"); }
});
test("S5-R12g/R13b static (installer): the Launcher is read once, hashed, written after the ACL and rolled back with the install; the token wipe retries, registers deletion at reboot and says what to do", () => {
  const s = fs.readFileSync(INST, "utf8"), at = (re) => s.search(re);
  assert.match(s, /Get-FileBytesOnce \$launcherSrc/); assert.ok(at(/Get-FileBytesOnce \$launcherSrc/) < at(/Set-VdLockedAcl \$plan\.installDir/), "launcher read before anything changes"); assert.ok(at(/Set-VdLockedAcl \$plan\.installDir/) < at(/WriteAllBytes\(\$plan\.launcherPath/), "ACL before the launcher is written"); assert.match(s, /written launcher hash differs/); assert.match(s, /launcher\.ps1/);
  assert.match(s, /for\(\$i=0;\$i -lt 5;\$i\+\+\)/); assert.match(s, /MoveFileEx/); assert.match(s, /revoke the token and delete/); assert.ok(!/EnrollmentToken\w*\s*[`"']/.test(s.match(/-Mode enroll[^\n]*/)[0]), "no token in the enrol task arguments");
});

P("S5-R12h when the Launcher runs the Agent the in-agent gate does not count or roll back (no double counting); without the Launcher it still protects", () => {
  const run = (env) => { const d = tmp(), st = path.join(d, "st"), sc = path.join(d, "agent.ps1"); fs.mkdirSync(st); fs.writeFileSync(sc, "# cur\n"); fs.writeFileSync(sc + ".prev", "# prev\n"); fs.writeFileSync(path.join(st, "update-pending-health.txt"), "2 0"); const f = path.join(d, "c.json"); fs.writeFileSync(f, JSON.stringify({ op: "gate", state: st, dir: d, times: 6 })); const r = spawnSync(PWSH, ["-NoProfile", "-File", DRV, "-CasePath", f], { encoding: "utf8", env: { ...process.env, DOTNET_SYSTEM_GLOBALIZATION_INVARIANT: "1", ...env } }); return JSON.parse(r.stdout).results; };
  assert.ok(run({ VD_LAUNCHER_ACTIVE: "1" }).every((x) => x === "launcher")); assert.deepEqual(run({ VD_LAUNCHER_ACTIVE: "" }).slice(0, 4), ["counted", "counted", "counted", "rolled_back"]);
});
