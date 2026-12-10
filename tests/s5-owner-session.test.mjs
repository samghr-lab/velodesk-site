/* S5: static proof of what the owner scripts may do (they run on the OWNER's machine). [source-proven + simulated]: no policy change, no exclusion, no install; refuses without a Snapshot confirmation. */
import test from "node:test"; import assert from "node:assert/strict"; import fs from "node:fs"; import path from "node:path"; import { spawnSync } from "node:child_process";
const D = path.resolve(import.meta.dirname, "../tools/win-vm-test"), rd = (f) => fs.readFileSync(path.join(D, f), "utf8");
const FORBIDDEN = /Set-ExecutionPolicy|Add-MpPreference|Set-MpPreference|Disable-|Stop-Service|Set-Service|New-Service|Install-|msiexec|reg(\.exe)?\s+add|New-ItemProperty|Set-ItemProperty|Set-AppLockerPolicy|ConvertFrom-CIPolicy|Set-RuleOption|netsh\s+advfirewall|bcdedit|Invoke-WebRequest|Invoke-RestMethod\s+-Uri\s+['"]?https?:\/\/(?!127)/i;
test("S5-OS1 Test-Policy-Owner.ps1 is read-only: no policy/exclusion/install/network command; it never prints PASS", () => {
  const s = rd("Test-Policy-Owner.ps1"); assert.doesNotMatch(s, FORBIDDEN); assert.doesNotMatch(s.replace(/RESULT RULE[^\n]*/, "").replace(/never prints PASS[^\n]*/g, ""), /['"]PASS[:'" ]/); assert.match(s, /OBSERVED/); });
test("S5-OS2 Run-Owner-Session.ps1: refuses without -SnapshotTaken / non-admin / non-5.1; no policy/exclusion/install; only its own throwaway folders are deleted; never declares closure", () => {
  const s = rd("Run-Owner-Session.ps1"); assert.doesNotMatch(s, FORBIDDEN); assert.match(s, /if\(-not \$SnapshotTaken\)\{[^}]*exit 2/); assert.match(s, /IsInRole/); assert.match(s, /Major -ne 5/);
  const rm = s.match(/Remove-Item[^\n]*/g) || []; assert.deepEqual(rm.map((x) => x.replace(/\s+/g, " ")), ['Remove-Item -Recurse -Force $pki,$cfg -ErrorAction SilentlyContinue']);
  assert.doesNotMatch(s.replace(/never declares[^\n]*|NEVER declares[^\n]*/g, "").replace(/S5 stays open[^\n]*/g, ""), /S5 (is )?closed/i); });
test("S5-OS3 Test-Tpm-Owner.ps1: only its throwaway key and test cert are removed; reports BLOCKED (exit 3) when no TPM", () => {
  const s = rd("Test-Tpm-Owner.ps1"); assert.match(s, /BLOCKED: no ready TPM[^\n]*exit 3/); assert.match(s, /-delkey \$key/); assert.doesNotMatch(s, /Set-ExecutionPolicy|Add-MpPreference|Disable-/); });
test("S5-OS4 [simulated, pwsh on Linux] the session script refuses (exit 2) without -SnapshotTaken and does nothing", (t) => {
  const pw = spawnSync("pwsh", ["-NoProfile", "-Command", "1"]); if (pw.status !== 0) return t.skip("no pwsh");
  const w = fs.mkdtempSync("/tmp/os4-"); const r = spawnSync("pwsh", ["-NoProfile", "-File", path.join(D, "Run-Owner-Session.ps1"), "-Repo", "/nonexistent", "-Work", w], { encoding: "utf8" });
  assert.equal(r.status, 2); assert.match(r.stdout, /Snapshot/); assert.deepEqual(fs.readdirSync(w), []); fs.rmSync(w, { recursive: true }); });
