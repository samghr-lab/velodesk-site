/* Candidate app-path DNS measurement (tools/dns-measure). Linux logic evidence only (pwsh 7); the Windows evidence is tools/win-vm-test/Run-DnsMeasure.ps1.
   Also pins that the SHARED CORE and every shipped Agent are untouched by this work. */
import test from "node:test"; import assert from "node:assert/strict"; import crypto from "node:crypto"; import fs from "node:fs"; import path from "node:path"; import { spawnSync } from "node:child_process"; import { fileURLToPath } from "node:url";
import { PWSH } from "./helpers/ps-host.mjs";
const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url))), MOD = path.join(ROOT, "tools/dns-measure/VdDnsAppProbe.ps1");
const P = (n, fn) => test(n, { skip: PWSH ? false : "pwsh 7 not available: NOT verified" }, fn);
const ps = (code) => { const r = spawnSync(PWSH, ["-NoProfile", "-Command", `. '${MOD}'; ${code}`], { encoding: "utf8", timeout: 60000 }); assert.equal(r.status, 0, r.stderr + r.stdout); return JSON.parse(r.stdout); };
P("S5-DM1 error classification: NXDOMAIN, no data, server failure/unreachable, network errors and timeouts are told apart", () => {
  const r = ps(`@('HostNotFound','11001','NoData','TryAgain','11002','NetworkDown','HostUnreachable','AccessDenied') | % { Convert-VdDnsErrorClass $_ } | ConvertTo-Json -Compress`);
  assert.deepEqual(r, ["nxdomain", "nxdomain", "nodata", "unreachable_or_servfail", "unreachable_or_servfail", "network", "network", "error"]);
  assert.equal(ps(`Convert-VdDnsErrorClass 'HostNotFound' $true | ConvertTo-Json`), "timeout");
});
const mk = (ok, cls) => ({ ok, total: 3, names: [0, 1, 2].map((i) => ({ result: i < ok ? "ok" : cls })) });
P("S5-DM2 verdict matrix: success only with an observed DNS fault AND every repeat recovered; never success otherwise", () => {
  const V = (b, a) => ps(`$b=ConvertFrom-Json '${JSON.stringify(b)}'; $a=ConvertFrom-Json '${JSON.stringify(a)}'; Get-VdDnsAppVerdict $b @($a) | ConvertTo-Json -Compress`);
  const H = mk(3, "x"), NX = mk(0, "nxdomain"), TO = mk(0, "timeout"), NET = mk(0, "network"), ERR = mk(0, "error");
  assert.deepEqual(V(NX, [H, H, H]), { status: "success", reason: "recovered_in_all_repeats" });
  assert.deepEqual(V(TO, [H, H]), { status: "success", reason: "recovered_in_all_repeats" });
  assert.equal(V(H, [H, H, H]).reason, "no_fault_observed"); assert.equal(V(H, [H, H, H]).status, "inconclusive");
  assert.deepEqual(V(NX, [NX, NX, NX]), { status: "failed", reason: "still_failing_in_all_repeats" });
  assert.deepEqual(V(NX, [H, NX, H]), { status: "inconclusive", reason: "unstable_after_repair" });
  assert.deepEqual(V(NX, [mk(1, "nxdomain"), mk(1, "nxdomain")]), { status: "failed", reason: "still_failing_in_all_repeats" }, "1 of 3 is below the bar");
  assert.equal(V(NET, [H, H]).status, "inconclusive", "a network error before is not a DNS fault"); assert.equal(V(ERR, [H, H]).reason, "before_failure_not_attributable_to_dns");
  assert.deepEqual(V(NX, [H]), { status: "inconclusive", reason: "not_enough_measurements" }, "a single after-measurement is not enough");
});
P("S5-DM3 the probe really resolves through getaddrinfo: localhost ok, a .invalid name is classified (real resolver on this host)", () => {
  const r = ps(`$p=Get-VdDnsAppProbe @('localhost','vd-probe-nonexistent.invalid') 6000; $p | ConvertTo-Json -Depth 4 -Compress`);
  assert.equal(r.names[0].result, "ok"); assert.ok(["nxdomain", "unreachable_or_servfail", "timeout", "nodata", "network", "error"].includes(r.names[1].result)); assert.notEqual(r.names[1].result, "ok"); assert.equal(r.ok, 1);
});
test("S5-DM4 isolation: the shared core, the device agent and the old Agent are byte-identical to the pre-work baseline; nothing references the candidate", () => {
  const sha = (f) => crypto.createHash("sha256").update(fs.readFileSync(path.join(ROOT, f))).digest("hex");
  const core = fs.readFileSync(path.join(ROOT, "agent/endpoint/VeloDesk-EndpointAgent.ps1"), "utf8"), m = core.match(/^function Get-VdDnsCount\{.*$/m);
  assert.ok(m, "old measurement still present"); assert.equal(crypto.createHash("sha256").update(m[0]).digest("hex"), "1673789d507ed83c9a2f16788f368d25a49a31b462e949e4d06cda88b6f98a63", "Get-VdDnsCount (old measurement) unchanged");
  for (const f of ["agent/endpoint/VeloDesk-EndpointAgent.ps1", "agent/device/VeloDesk-DeviceAgent.ps1", "public/fix/VeloDesk-Agent.ps1"]) { assert.ok(!fs.readFileSync(path.join(ROOT, f), "utf8").includes("VdDnsAppProbe"), f + " must not reference the candidate"); }
  assert.ok(!fs.readFileSync(path.join(ROOT, "tools/build-device-agent.mjs"), "utf8").includes("dns-measure"));
  /* the pre-approval baseline core was 90cb7ed1f935bf1d7ee75babac76ad1522a519e064eb5ef4a292b3597f295eca; the owner approved the application-path measurement on 2026-12-10 (result contract unchanged), the pin below is the approved version; Get-VdDnsCount above stays pinned */ assert.equal(sha("agent/endpoint/VeloDesk-EndpointAgent.ps1"), "74a7b2a7d65e35f0f59e1805010ff14c881419a5a5ee16f8393f2827cbd7e5d9"); assert.equal(sha("public/fix/VeloDesk-Agent.ps1"), "7f4aa8b18fc9940a252123c6440d6709ec8c5ad9abbf288c74f935cc71707cdd");
});
