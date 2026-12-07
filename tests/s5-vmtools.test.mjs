/* S5: the Windows VM test tooling (generator + runner). Only its Linux-checkable parts: the generator output and that the runner parses. The runner itself has NOT been run on Windows. */
import test from "node:test"; import assert from "node:assert/strict"; import fs from "node:fs"; import os from "node:os"; import path from "node:path"; import crypto from "node:crypto"; import { spawnSync } from "node:child_process"; import { fileURLToPath } from "node:url";
import { PWSH, PS_ENV } from "./helpers/ps-host.mjs";
const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url))), GEN = path.join(ROOT, "tools/win-vm-test/make-test-config.mjs"), RUN = path.join(ROOT, "tools/win-vm-test/Run-Phase123.ps1"), DRV = path.join(ROOT, "agent/device/tests/Drive-DeviceAgent.ps1");
const sha = (f) => crypto.createHash("sha256").update(fs.readFileSync(f)).digest("hex");
test("S5-V1 generator: valid test config + invalid config + matching hashes; private keys only in a TEST-ONLY file; refuses a non-https URL; the agent accepts the good config and rejects the bad one", { skip: PWSH ? false : "pwsh not available" }, () => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "vd-gen-")), r = spawnSync("node", [GEN, d], { encoding: "utf8" }); assert.equal(r.status, 0, r.stderr); const i = JSON.parse(r.stdout);
  assert.equal(i.agentSha256, sha(i.agentPath)); assert.equal(i.configSha256, sha(i.configPath)); assert.equal(i.badConfigSha256, sha(i.badConfigPath)); assert.ok(fs.existsSync(path.join(d, "TEST-ONLY-private-keys.json")));
  for (const f of ["agent.json", "agent-bad.json", "inputs.json"]) assert.ok(!/PRIVATE KEY/.test(fs.readFileSync(path.join(d, f), "utf8")), f + " must not hold private keys");
  assert.equal(spawnSync("node", [GEN, d, "http://x.example"], { encoding: "utf8" }).status, 2);
  const cf = path.join(d, "case.json"); fs.writeFileSync(cf, JSON.stringify({ op: "config", cases: [JSON.parse(fs.readFileSync(i.configPath, "utf8")), JSON.parse(fs.readFileSync(i.badConfigPath, "utf8"))] }));
  const o = JSON.parse(spawnSync(PWSH, ["-NoProfile", "-File", DRV, "-CasePath", cf], { encoding: "utf8", env: PS_ENV }).stdout).results; assert.equal(o[0].problem, null); assert.notEqual(o[1].problem, null);
});
test("S5-V2 runner: parses, never uses Bypass/TLS overrides, only touches the agent's own default locations, refuses a dirty machine, records failures without stopping", { skip: PWSH ? false : "pwsh not available" }, () => {
  const s = fs.readFileSync(RUN, "utf8"), code = s.replace(/<#[\s\S]*?#>/, "");
  const p = spawnSync(PWSH, ["-NoProfile", "-Command", `$e=$null;$t=$null;[void][System.Management.Automation.Language.Parser]::ParseFile('${RUN}',[ref]$t,[ref]$e);$e.Count`], { encoding: "utf8", env: PS_ENV }); assert.equal(p.stdout.trim(), "0");
  assert.ok(!/ExecutionPolicy\s+Bypass|ServerCertificateValidation|Set-MpPreference|Add-MpPreference|DisableRealtime/i.test(code)); assert.match(code, /refusing to run/); assert.match(code, /catch\{ \$r=@\{result='FAIL';evidence="runner_error/);
  assert.ok(!/Remove-Item[^\n]*Endpoint/i.test(code) && !/VeloDesk-EndpointAgent/.test(code), "old Agent not referenced");
});
