/* D2.10 option C, Agent side: -ExpiresAt is advisory (the SERVER decides). Refuse to start with < 3 min left; the YES prompt times out. [simulated]: PowerShell 7 on LINUX, pure functions + the early-refusal path.
   NOT run on Windows; the interactive console prompt (real keyboard) is NOT exercised here - only its logic through an injected key source. */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";

const PS = path.resolve(import.meta.dirname, "../agent/endpoint/VeloDesk-EndpointAgent.ps1");
const ENV = { ...process.env, DOTNET_SYSTEM_GLOBALIZATION_INVARIANT: "1" };
const PWSH = [process.env.PWSH, "/opt/pwsh/pwsh", "pwsh"].filter(Boolean).find((p) => { try { return spawnSync(p, ["-NoProfile", "-Command", "1"], { env: ENV }).status === 0; } catch { return false; } });
const need = (t) => { if (PWSH) return false; if (process.env.VELODESK_REQUIRE_PWSH === "1") assert.fail("pwsh required but not found"); t.skip("no pwsh available"); return true; };
const ps = (cmd) => { const r = spawnSync(PWSH, ["-NoProfile", "-Command", `. '${PS}'; ${cmd}`], { encoding: "utf8", env: ENV }); assert.equal(r.status, 0, r.stdout + r.stderr); return r.stdout.trim(); };
const win = (exp, now) => JSON.parse(ps(`Test-VdStartWindow '${exp}' ([datetime]::Parse('${now}',[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal)) | ConvertTo-Json -Compress`));
const NOW = "2027-01-15T08:00:00Z";

test("AX-01 start window: 3 min is the margin - at exactly 180 s it starts, at 179 s it refuses; the past and garbage refuse", (t) => {
  if (need(t)) return;
  assert.equal(win("2027-01-15T08:03:00Z", NOW).ok, true);
  const late = win("2027-01-15T08:02:59Z", NOW); assert.equal(late.ok, false); assert.equal(late.reason, "too_late_to_start");
  assert.equal(win("2027-01-15T07:00:00Z", NOW).ok, false);
  assert.equal(win("2027-01-15T08:15:00Z", NOW).ok, true); assert.equal(win("2027-01-15T08:15:00Z", NOW).remainingSec, 900);
  for (const bad of ["tomorrow", "2027-01-15", "2027-01-15T08:15:00+01:00", "2027-01-15 08:15:00Z"]) assert.equal(win(bad, NOW).reason, "bad_expires_at", bad);
});
test("AX-02 no -ExpiresAt keeps the old behaviour (ok, no expiry given)", (t) => {
  if (need(t)) return;
  assert.deepEqual(JSON.parse(ps("Test-VdStartWindow '' (Get-Date).ToUniversalTime() | ConvertTo-Json -Compress")), { ok: true, reason: "no_expiry_given", remainingSec: null });
});
test("AX-03 the YES prompt: typed YES+Enter is returned; no input until the deadline returns null (timeout) quickly; Backspace works; the buffer is capped", (t) => {
  if (need(t)) return;
  const keys = `$q=[System.Collections.Queue]::new(); foreach($c in 'Y','E','S'){ $q.Enqueue([pscustomobject]@{Key=$c;KeyChar=[char]$c}) }; $q.Enqueue([pscustomobject]@{Key='Enter';KeyChar=[char]13}); $poll={ if($q.Count){$q.Dequeue()} }`;
  assert.equal(ps(`${keys}; '[' + (Read-VdConfirm ((Get-Date).ToUniversalTime().AddSeconds(30)) $poll) + ']'`), "[YES]");
  const t0 = Date.now(); assert.equal(ps(`$r = Read-VdConfirm ((Get-Date).ToUniversalTime().AddSeconds(1)) {$null}; if($null -eq $r){'TIMEOUT'}else{'GOT'}`), "TIMEOUT"); assert.ok(Date.now() - t0 < 8000);
  const bs = `$q=[System.Collections.Queue]::new(); foreach($c in 'Y','E','X'){ $q.Enqueue([pscustomobject]@{Key=$c;KeyChar=[char]$c}) }; $q.Enqueue([pscustomobject]@{Key='Backspace';KeyChar=[char]8}); foreach($c in 'S'){ $q.Enqueue([pscustomobject]@{Key=$c;KeyChar=[char]$c}) }; $q.Enqueue([pscustomobject]@{Key='Enter';KeyChar=[char]13}); $poll={ if($q.Count){$q.Dequeue()} }`;
  assert.equal(ps(`${bs}; '[' + (Read-VdConfirm ((Get-Date).ToUniversalTime().AddSeconds(30)) $poll) + ']'`), "[YES]");
  assert.equal(ps(`$q=[System.Collections.Queue]::new(); 1..40 | % { $q.Enqueue([pscustomobject]@{Key='A';KeyChar=[char]'A'}) }; $q.Enqueue([pscustomobject]@{Key='Enter';KeyChar=[char]13}); (Read-VdConfirm ((Get-Date).ToUniversalTime().AddSeconds(30)) {if($q.Count){$q.Dequeue()}}).Length`), "16");
});
test("AX-04 the deadline is checked BEFORE a waiting key: a late YES is not accepted", (t) => {
  if (need(t)) return;
  assert.equal(ps(`$r = Read-VdConfirm ((Get-Date).ToUniversalTime().AddSeconds(-1)) {[pscustomobject]@{Key='Y';KeyChar=[char]'Y'}}; if($null -eq $r){'TIMEOUT'}else{'GOT'}`), "TIMEOUT");
});
test("AX-05 the script itself refuses to start with an expired / too-late challenge: exit 2, nothing signed, no result file", (t) => {
  if (need(t)) return;
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "vd-ax-")), out = path.join(home, "r.json");
  const a = ["-NoProfile", "-File", PS, "-Mode", "dns", "-RunId", "rn_" + "a".repeat(32), "-Nonce", "A".repeat(43), "-DeviceId", "dv_" + "b".repeat(32), "-OutFile", out];
  for (const exp of ["2020-01-01T00:00:00Z", new Date(Date.now() + 120_000).toISOString().replace(/\.\d+Z$/, "Z"), "garbage"]) {
    const r = spawnSync(PWSH, [...a, "-ExpiresAt", exp], { encoding: "utf8", env: { ...ENV, HOME: home }, input: "YES\n" });
    assert.equal(r.status, 2, exp + "\n" + r.stdout + r.stderr); assert.match(r.stdout, /no longer usable/); assert.equal(fs.existsSync(out), false, "no result written for " + exp);
  }
});
test("AX-06 wiring [source-proven]: the YES prompt uses the timed reader only when -ExpiresAt is given, with the same 3 min margin as the start gate", () => {
  const s = fs.readFileSync(PS, "utf8");
  assert.match(s, /\[string\]\$ExpiresAt/); assert.match(s, /\$StartMarginSec=180/);
  assert.match(s, /Test-VdStartWindow \$ExpiresAt .*\$StartMarginSec/);
  assert.match(s, /Read-VdConfirm \(\[datetime\]::Parse\(\$ExpiresAt[^\n]*AddSeconds\(-\$StartMarginSec\)\)/);
  assert.match(s, /if\(\$null -eq \$ans\)\{[^\n]*Stop-Early 'cancelled'\}/);
});
test("AX-07 boundary: at exactly the deadline the prompt is over (a key available at that instant is not read)", (t) => {
  if (need(t)) return;
  assert.equal(ps(`$d=[datetime]::Parse('2027-01-15T08:00:00Z',[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal); $r = Read-VdConfirm $d {[pscustomobject]@{Key='Y';KeyChar=[char]'Y'}} {$d}; if($null -eq $r){'TIMEOUT'}else{'GOT'}`), "TIMEOUT");
});
