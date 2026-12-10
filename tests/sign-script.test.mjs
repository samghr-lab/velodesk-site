/* Release signing path (owner decision 2026-11-25). [simulated]: the REFUSAL logic of tools/Sign-VeloDesk.ps1 under PowerShell 7 on LINUX with .NET-made test certificates.
   NOT TESTED anywhere: real Set-AuthenticodeSignature, a hardware token, a real .pfx from the owner, timestamping. The first proof will be the rehearsal job (.github/workflows/windows-package.yml, throwaway certificate) and the first real release. */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";

const ROOT = path.resolve(import.meta.dirname, ".."), SIGN = path.join(ROOT, "tools/Sign-VeloDesk.ps1");
const ENV = { ...process.env, DOTNET_SYSTEM_GLOBALIZATION_INVARIANT: "1" };
for (const k of ["VD_SIGNING_THUMBPRINT", "VD_SIGNING_PFX", "VD_SIGNING_PFX_PASSWORD"]) delete ENV[k];
const PWSH = [process.env.PWSH, "/opt/pwsh/pwsh", "pwsh"].filter(Boolean).find((p) => { try { return spawnSync(p, ["-NoProfile", "-Command", "1"], { env: ENV }).status === 0; } catch { return false; } });
const need = (t) => { if (PWSH) return false; if (process.env.VELODESK_REQUIRE_PWSH === "1") assert.fail("pwsh required but not found"); t.skip("no pwsh available"); return true; };
const ps = (cmd, env = {}) => { const r = spawnSync(PWSH, ["-NoProfile", "-Command", `. '${SIGN}'; ${cmd}`], { encoding: "utf8", env: { ...ENV, ...env } }); assert.equal(r.status, 0, r.stdout + r.stderr); return r.stdout.trim(); };
const json = (cmd, env) => JSON.parse(ps(cmd + " | ConvertTo-Json -Compress", env));

const MK = `
Add-Type -AssemblyName System.Security
function New-TestCert([string]$Subject,[string[]]$Eku,[datetime]$From,[datetime]$To,[bool]$SelfSigned=$true,$Issuer=$null,[bool]$IsCA=$false){
  $rsa=[System.Security.Cryptography.RSA]::Create(2048)
  $req=New-Object System.Security.Cryptography.X509Certificates.CertificateRequest("CN=$Subject",$rsa,[System.Security.Cryptography.HashAlgorithmName]::SHA256,[System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
  if($Eku.Count){ $c=New-Object System.Security.Cryptography.OidCollection; foreach($o in $Eku){[void]$c.Add((New-Object System.Security.Cryptography.Oid($o)))}; $req.CertificateExtensions.Add((New-Object System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension($c,$false))) }
  if($IsCA){ $req.CertificateExtensions.Add((New-Object System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension($true,$false,0,$true))) }
  if($SelfSigned){ return $req.CreateSelfSigned([DateTimeOffset]$From,[DateTimeOffset]$To) }
  $serial=[byte[]](1..8); $pub=$req.Create($Issuer,[DateTimeOffset]$From,[DateTimeOffset]$To,$serial); return [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::CopyWithPrivateKey($pub,$rsa)
}
$now=[datetime]::Parse('2027-01-15T08:00:00Z',[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal)
$CS='1.3.6.1.5.5.7.3.3'
$ca=New-TestCert 'Test CA' @() $now.AddYears(-10) $now.AddYears(10) $true $null $true
function Issue($eku,$from,$to){ New-TestCert 'Owner' $eku $from $to $false $ca }
`;
const chk = (expr, release = "$false") => json(`${MK}; $c = ${expr}; Test-VdSigningCert $c $now ${release}`);

test("SG-01 certificate checks: a valid owner certificate passes; every defect refuses with its own reason", (t) => {
  if (need(t)) return;
  assert.deepEqual(chk("Issue @($CS) $now.AddDays(-1) $now.AddYears(1)", "$true"), { ok: true, reason: "ok" });
  assert.equal(chk("Issue @('1.3.6.1.5.5.7.3.1') $now.AddDays(-1) $now.AddYears(1)").reason, "not_a_code_signing_certificate", "server-auth only");
  assert.equal(chk("Issue @() $now.AddDays(-1) $now.AddYears(1)").reason, "not_a_code_signing_certificate", "no EKU at all");
  assert.equal(chk("Issue @($CS) $now.AddYears(-2) $now.AddDays(-1)").reason, "expired");
  assert.equal(chk("Issue @($CS) $now.AddYears(-2) $now").reason, "expired", "expiring at this very instant is expired");
  assert.equal(chk("Issue @($CS) $now.AddDays(1) $now.AddYears(1)").reason, "not_yet_valid");
  assert.equal(chk("Issue @($CS) $now.AddDays(-1) $now.AddDays(29)").reason, "expires_too_soon");
  assert.equal(chk("Issue @($CS) $now.AddDays(-1) $now.AddDays(31)").ok, true, "31 days left is enough");
  assert.equal(chk("Issue @($CS) $now.AddDays(-1) $now.AddDays(30)").ok, true, "exactly 30 days left is still enough");
  assert.equal(chk("$null").reason, "no_certificate");
  assert.equal(chk("[System.Security.Cryptography.X509Certificates.X509Certificate2]::new([byte[]](Issue @($CS) $now.AddDays(-1) $now.AddYears(1)).RawData)").reason, "no_private_key", "public part only");
});
test("SG-02 a self-signed certificate is refused in release mode but still allowed in the default mode", (t) => {
  if (need(t)) return;
  const ss = "(New-TestCert 'Self' @($CS) $now.AddDays(-1) $now.AddYears(1))";
  assert.equal(chk(ss, "$true").reason, "self_signed_not_allowed_in_release");
  assert.equal(chk(ss, "$false").ok, true);
});
const ks = (rel, tp = "", pfx = "", etp = "", epfx = "", epw = "", root = "/proj") => json(`Test-VdKeySource ${rel} '${tp}' '${pfx}' '${etp}' '${epfx}' '${epw}' '${root}'`);
test("SG-03 key source: release needs exactly one source; the thumbprint is 40 hex; a .pfx must exist, sit OUTSIDE the project and have its password in the environment", (t) => {
  if (need(t)) return;
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "vd-sg-")), proj = path.join(tmp, "proj"), outside = path.join(tmp, "keys"); fs.mkdirSync(proj); fs.mkdirSync(outside);
  const good = path.join(outside, "owner.pfx"), inside = path.join(proj, "owner.pfx"), txt = path.join(outside, "owner.txt"); for (const f of [good, inside, txt]) fs.writeFileSync(f, "x");
  const TP = "A".repeat(40);
  assert.equal(ks("$false").source, "default"); assert.equal(ks("$false", "garbage").ok, true, "default mode ignores the key arguments");
  assert.equal(ks("$true").reason, "no_key_source");
  assert.equal(ks("$true", TP, good, "", "", "pw", proj).reason, "ambiguous_key_source");
  assert.equal(ks("$true", "", "", TP, good, "pw", proj).reason, "ambiguous_key_source", "environment sources count too");
  assert.equal(ks("$true", "ABC").reason, "bad_thumbprint"); assert.equal(ks("$true", "Z".repeat(40)).reason, "bad_thumbprint"); assert.equal(ks("$true", "A".repeat(41)).reason, "bad_thumbprint");
  assert.deepEqual(ks("$true", TP), { ok: true, reason: "ok", source: "store" }); assert.equal(ks("$true", "", "", TP).source, "store", "thumbprint from the environment");
  assert.equal(ks("$true", "", txt, "", "", "pw", proj).reason, "pfx_wrong_extension");
  assert.equal(ks("$true", "", path.join(outside, "missing.pfx"), "", "", "pw", proj).reason, "pfx_not_found");
  assert.equal(ks("$true", "", inside, "", "", "pw", proj).reason, "pfx_inside_project");
  assert.equal(ks("$true", "", good, "", "", "", proj).reason, "pfx_password_missing");
  assert.deepEqual(ks("$true", "", good, "", "", "pw", proj), { ok: true, reason: "ok", source: "pfx" });
  assert.equal(ks("$true", "", good, "", "", "pw", outside).reason, "pfx_inside_project", "a root that CONTAINS the key folder refuses too");
  assert.equal(ks("$true", "", good, "", "", "pw", path.join(tmp, "pro")).ok, true, "prefix of a sibling name is not 'inside'");
});
test("SG-03b F7 a .pfx others can read is refused (Windows ACL entries), and an unreadable ACL refuses too", (t) => {
  if (need(t)) return;
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "vd-sg-")), proj = path.join(tmp, "proj"), outside = path.join(tmp, "keys"); fs.mkdirSync(proj); fs.mkdirSync(outside);
  const good = path.join(outside, "owner.pfx"); fs.writeFileSync(good, "x");
  const ME = "S-1-5-21-1-2-3-1001", E = (sid, type = "Allow") => `[pscustomobject]@{Sid='${sid}';Type='${type}'}`;
  const acl = (entries, cur = ME, check = "$true") => json(`Test-VdKeySource $true '' '${good}' '' '' 'pw' '${proj}' ${check} @(${entries.join(",")}) '${cur}'`);
  assert.deepEqual(acl([E(ME), E("S-1-5-18"), E("S-1-5-32-544")]), { ok: true, reason: "ok", source: "pfx" });
  for (const sid of ["S-1-5-32-545", "S-1-5-11", "S-1-1-0", "S-1-5-21-9-9-9-500"]) assert.equal(acl([E(ME), E(sid)]).reason, "pfx_acl_too_open", sid);
  assert.equal(acl([E(ME), E("S-1-5-32-545", "Deny")]).ok, true, "a Deny entry only restricts");
  assert.equal(acl([], ME).reason, "pfx_acl_unverifiable"); assert.equal(acl([E(ME)], "").reason, "pfx_acl_unverifiable", "no current SID => closed");
  assert.equal(json(`Test-VdKeySource $true '' '${good}' '' '' 'pw' '${proj}' $true $null '${ME}'`).reason, "pfx_acl_unverifiable", "ACL could not be read => closed");
  assert.equal(json(`Test-VdKeySource $true '' '${good}' '' '' 'pw' '${proj}' $false $null ''`).ok, true, "the check is Windows-only (CheckAcl off elsewhere)");
});
test("SG-04 the script itself refuses before touching any certificate: exit 2, a clear reason, nothing signed", (t) => {
  if (need(t)) return;
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "vd-sg-")); const sums = path.join(tmp, "public", "SHA256SUMS.txt"); fs.mkdirSync(path.join(tmp, "public", "assets"), { recursive: true });
  const run = (args, env = {}) => spawnSync(PWSH, ["-NoProfile", "-File", SIGN, "-Root", tmp, ...args], { encoding: "utf8", env: { ...ENV, ...env } });
  for (const [args, env, reason] of [[["-Release"], {}, "no_key_source"], [["-Release", "-Thumbprint", "nope"], {}, "bad_thumbprint"], [["-Release", "-PfxPath", "/nonexistent/x.pfx"], {}, "pfx_not_found"], [["-Release", "-Thumbprint", "A".repeat(40), "-PfxPath", "/x.pfx"], {}, "ambiguous_key_source"]]) {
    const r = run(args, env); assert.equal(r.status, 2, reason + "\n" + r.stdout + r.stderr); assert.match(r.stdout, new RegExp("Refused: " + reason)); assert.equal(fs.existsSync(sums), false);
  }
});
test("SG-05 [source-proven] no secret on the command line, none in the repository, the agent is signed as a COPY, signing is verified afterwards", () => {
  const s = fs.readFileSync(SIGN, "utf8");
  assert.doesNotMatch(s, /\[string\]\$Password|\[securestring\]\$Password|-Password\b/i, "no password parameter");
  assert.match(s, /\$env:VD_SIGNING_PFX_PASSWORD/); assert.doesNotMatch(s, /Export-PfxCertificate|Export-Certificate[^\n]*-Type\s+Pfx/i, "the private key is never exported");
  // S5 (owner request 2026-12-10): -IncludeAgent now signs COPIES of the Endpoint Agent AND the Device Agent family; same guarantee (only dist\agent copies, never the sources)
  assert.match(s, /\$agentCopies \+= \$copy/); assert.match(s, /VeloDesk-DeviceAgent\.ps1/); assert.match(s, /VeloDesk-DeviceLauncher\.ps1/); assert.match(s, /dist\\agent/); assert.doesNotMatch(s, /Set-AuthenticodeSignature -FilePath \$src/);
  assert.match(s, /Test-VdSignedFile \$f \$cert\.Thumbprint/); assert.match(s, /exit 3/);
  const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => e.isDirectory() ? (["node_modules", ".git"].includes(e.name) ? [] : walk(path.join(d, e.name))) : [path.join(d, e.name)]);
  const files = walk(ROOT); assert.ok(files.length > 100, "non-vacuity");
  assert.deepEqual(files.filter((f) => /\.(pfx|p12)$/i.test(f)).map((f) => path.relative(ROOT, f)), []);
  assert.deepEqual(files.filter((f) => /\.(pem|key)$/i.test(f) && /-----BEGIN (RSA |EC |ENCRYPTED )?PRIVATE KEY-----/.test(fs.readFileSync(f, "utf8"))).map((f) => path.relative(ROOT, f)), [], "no private key file");
});
