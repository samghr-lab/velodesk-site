/* S5 interop: the Node platform and the PowerShell Device Agent must agree on every security verdict. Runs the agent's pure-logic functions under PowerShell 7 (pwsh).
   THIS IS NOT A WINDOWS TEST: Windows-only parts (CNG key, restore point, services, admin check, NTFS swap) are NOT exercised here. Skipped visibly if pwsh is absent; VELODESK_REQUIRE_PWSH=1 makes absence a failure. */
import test from "node:test"; import assert from "node:assert/strict"; import crypto from "node:crypto"; import fs from "node:fs"; import os from "node:os"; import path from "node:path"; import { spawnSync } from "node:child_process"; import { fileURLToPath } from "node:url";
import { newDeviceKey } from "../lib/integrity/signed-result.mjs"; import { signBytes, canonicalJson, sha256Hex } from "../lib/integrity/manifest.mjs";
import { signExecRequest, verifyExecRequest } from "../lib/platform/exec-request.mjs"; import { classify, SYSTEM_CLASS } from "../lib/platform/execution-policy.mjs"; import { requestString } from "../lib/platform/device-auth.mjs"; import { verifyBytes } from "../lib/integrity/manifest.mjs"; import { IDS } from "../lib/fix/catalog.mjs";
import { RELEASE_SCHEMA } from "../lib/platform/agent-update.mjs";
const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url))), DRV = path.join(ROOT, "agent/device/tests/Drive-DeviceAgent.ps1"), AGENT = path.join(ROOT, "agent/device/VeloDesk-DeviceAgent.ps1");
import { PWSH } from "./helpers/ps-host.mjs";
if (!PWSH && process.env.VELODESK_REQUIRE_PWSH) throw new Error("VELODESK_REQUIRE_PWSH is set but pwsh 7 was not found");
const T = (name, fn) => test(name, { skip: PWSH ? false : "pwsh 7 not available: interop NOT verified" }, fn);
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "vd-s5-")); 
function drive(c) { const d = tmp(), f = path.join(d, "case.json"); fs.writeFileSync(f, JSON.stringify(c)); const r = spawnSync(PWSH, ["-NoProfile", "-File", DRV, "-CasePath", f], { encoding: "utf8", env: { ...process.env, DOTNET_SYSTEM_GLOBALIZATION_INVARIANT: "1" } }); assert.equal(r.status, 0, r.stderr + r.stdout); return JSON.parse(r.stdout); }
const hex = (n) => crypto.randomBytes(n).toString("hex"), NOW = 1_800_000_000_000, DEV = "dv_" + hex(16), TEN = "acme-corp";
const mk = (x = {}) => ({ approvalId: null, category: "automatic", deviceId: DEV, fixId: "dns", issuedAt: NOW - 1000, kid: "x1", nonce: crypto.randomBytes(32).toString("base64url"), notAfter: NOW + 5 * 60_000, runId: "rn_" + hex(16), tenantId: TEN, ticketNo: 7, ...x });

T("S5-I1 execution requests: PowerShell and Node return the SAME verdict (and reason) for genuine, tampered, wrong key, wrong device/company, expired, future, replayed and malformed requests", () => {
  const k = newDeviceKey(), other = newDeviceKey(), good = signExecRequest(mk(), { privateKeyPem: k.privateKeyPem }), seenReq = signExecRequest(mk(), { privateKeyPem: k.privateKeyPem });
  const cases = [
    ["genuine", good], ["approved", signExecRequest(mk({ category: "approved", approvalId: "ap_abc123", fixId: "audio" }), { privateKeyPem: k.privateKeyPem })],
    ["fix swapped after signing", { ...good, fixId: "audio" }], ["ticket changed", { ...good, ticketNo: 8 }], ["category upgraded", { ...good, category: "approved", approvalId: "ap_zzz" }],
    ["wrong signing key", signExecRequest(mk(), { privateKeyPem: other.privateKeyPem })], ["unknown kid", signExecRequest(mk({ kid: "zz" }), { privateKeyPem: k.privateKeyPem })],
    ["other device", signExecRequest(mk({ deviceId: "dv_" + hex(16) }), { privateKeyPem: k.privateKeyPem })], ["other company", signExecRequest(mk({ tenantId: "evil-corp" }), { privateKeyPem: k.privateKeyPem })],
    ["expired", signExecRequest(mk({ issuedAt: NOW - 600_000, notAfter: NOW - 1 }), { privateKeyPem: k.privateKeyPem })], ["future", signExecRequest(mk({ issuedAt: NOW + 3_600_000, notAfter: NOW + 3_700_000 }), { privateKeyPem: k.privateKeyPem })],
    ["extra field", { ...good, cmd: "calc" }], ["missing field", (({ nonce, ...r }) => r)(good)], ["replayed run", seenReq], ["sig garbage", { ...good, sig: "A".repeat(86) }], ["sig non-canonical", { ...good, sig: good.sig.slice(0, 85) + (good.sig.endsWith("A") ? "B" : "A") }],
  ];
  const sd = tmp(), runIds = [seenReq.runId];
  const out = drive({ op: "exec", stateDir: sd, seen: runIds, cfg: { deviceId: DEV, tenantId: TEN, execKeys: { x1: k.publicKeyPem } }, cases: cases.map(([, req]) => ({ req, nowMs: NOW })) }).results;
  cases.forEach(([name, req], i) => { const n = verifyExecRequest(req, { publicKeys: { x1: k.publicKeyPem }, deviceId: DEV, tenantId: TEN, now: NOW, seenRunIds: new Set(runIds) }); assert.equal(out[i].ok, n.ok, `${name}: ok differs (ps=${out[i].reason}, node=${n.reason})`); if (!n.ok) assert.equal(out[i].reason, n.reason, `${name}: reason differs`); });
  assert.equal(out[0].ok, true); assert.equal(out.filter((o) => o.ok).length, 2, "only the two genuine requests pass");
});

T("S5-I2 the Agent's own policy is independent of the platform: it refuses network/sfc/slow/explorer even with a valid platform signature, and runs automatic ONLY for dns", () => {
  const k = newDeviceKey(); const reqs = IDS.flatMap((fixId) => ["automatic", "approved"].map((category) => signExecRequest(mk({ fixId, category, approvalId: category === "approved" ? "ap_abc123" : null }), { privateKeyPem: k.privateKeyPem })));
  const out = drive({ op: "exec", stateDir: tmp(), cfg: { deviceId: DEV, tenantId: TEN, execKeys: { x1: k.publicKeyPem } }, cases: reqs.map((req) => ({ req, nowMs: NOW })) }).results;
  reqs.forEach((r, i) => { assert.equal(out[i].ok, true, "platform signature is fine"); const runs = ["dns", "audio", "update", "printer"].includes(r.fixId) && !(r.category === "automatic" && r.fixId !== "dns"); assert.equal(out[i].policy === null, runs, `${r.fixId}/${r.category}: agent policy ${out[i].policy}`); });
  for (const f of ["network", "sfc", "slow", "explorer"]) assert.equal(SYSTEM_CLASS[f], "human", "platform agrees: human");
  assert.ok(Object.entries(SYSTEM_CLASS).every(([f, c]) => c !== "human" || out[reqs.findIndex((r) => r.fixId === f)].policy));
});

T("S5-I3 signed Agent releases: same verdicts in PowerShell and Node; rollback / replayed-old / unsigned / tampered / skipped-minVersion refused", () => {
  const rk = newDeviceKey(), bytes = Buffer.from("# agent v5\n"), m = (x = {}) => ({ kid: "r1", minVersion: 1, notBefore: NOW - 1000, schema: RELEASE_SCHEMA, sha256: sha256Hex(bytes), size: bytes.length, version: 5, ...x }), rel = (man, key = rk) => ({ manifest: man, sig: signBytes(canonicalJson(man), key.privateKeyPem) });
  const C = [["ok", rel(m()), 3, 0, true], ["rollback below floor", rel(m({ version: 4 })), 3, 4, false], ["not newer", rel(m({ version: 3 })), 3, 0, false], ["wrong key", rel(m(), newDeviceKey()), 3, 0, false], ["unknown kid", rel(m({ kid: "zz" })), 3, 0, false],
    ["tampered version", { manifest: m({ version: 9 }), sig: rel(m()).sig }, 3, 0, false], ["unsigned", { manifest: m(), sig: "" }, 3, 0, false], ["notBefore future", rel(m({ notBefore: NOW + 9_999_999 })), 3, 0, false], ["minVersion above current", rel(m({ minVersion: 4 })), 3, 0, false], ["extra field", rel({ ...m(), x: 1 }), 3, 0, false], ["wrong schema", rel(m({ schema: "evil/1" })), 3, 0, false]];
  const out = drive({ op: "release", cfg: { releaseKeys: { r1: rk.publicKeyPem } }, cases: C.map(([, r, cur, floor]) => ({ rel: r, cur, floor, nowMs: NOW })) }).results;
  C.forEach(([name, , , , want], i) => assert.equal(out[i].ok, want, `${name}: ${out[i].reason}`));
});

T("S5-I4 the Agent's request signature (device auth) is accepted by the platform's verifier; changing method/path/body/ts/nonce breaks it", () => {
  const body = JSON.stringify({ a: 1 }), r = drive({ op: "auth", path: "/api/device/claim", body, deviceId: DEV, nowMs: NOW }), h = r.headers, pub = r.publicKeyPem;
  const s = (o = {}) => requestString({ method: "POST", path: "/api/device/claim", ts: h["x-vd-ts"], nonce: h["x-vd-nonce"], body, ...o });
  assert.equal(verifyBytes(s(), h["x-vd-sig"], pub), true, "genuine PS signature verifies in Node");
  for (const o of [{ method: "GET" }, { path: "/api/device/result" }, { body: "{}" }, { ts: "1" }, { nonce: "x" + h["x-vd-nonce"] }]) assert.equal(verifyBytes(s(o), h["x-vd-sig"], pub), false, JSON.stringify(Object.keys(o)));
});

T("S5-I5 Agent configuration: http, unpinned or malformed keys, bad ids are refused", () => {
  const k = newDeviceKey(), good = { platformUrl: "https://platform.example", tenantId: TEN, deviceId: DEV, execKeys: { x1: k.publicKeyPem }, releaseKeys: { r1: k.publicKeyPem }, version: 1 };
  const C = [[good, null], [{ ...good, platformUrl: "http://platform.example" }, "platform_url_must_be_https"], [{ ...good, platformUrl: "https://a.b/../x" }, "platform_url_must_be_https"], [{ ...good, execKeys: {} }, "empty_execKeys"], [{ ...good, execKeys: { x1: "junk" } }, "bad_key_in_execKeys"],
    [{ ...good, releaseKeys: undefined }, "no_releaseKeys"], [{ ...good, deviceId: "x" }, "bad_device"], [{ ...good, tenantId: "../x" }, "bad_tenant"]];
  const out = drive({ op: "config", cases: C.map(([c]) => c) }).results; C.forEach(([, want], i) => assert.equal(out[i].problem, want, JSON.stringify(want)));
});

T("S5-I8 update rollback: a failed health check restores the previous agent byte-for-byte (hash re-verified), keeps the floor raised so the same version is never retried, clears the pending marker; a throwing health check is a failure; a version number that disagrees with the file is refused", () => {
  const d = tmp(), st = path.join(d, "state"), script = path.join(d, "agent.ps1"), old = "# old agent\n$AgentVersion=5\n"; fs.writeFileSync(script, old);
  const v = (b, x = {}, h) => ({ bytesB64: Buffer.from(b).toString("base64"), health: h, manifest: { size: Buffer.byteLength(b), sha256: sha256Hex(Buffer.from(b)), version: 6, ...x } });
  const nw = "# new agent\n$AgentVersion=6\n", lie = "# liar\n$AgentVersion=2\n";
  const out = drive({ op: "install", dir: d, state: st, cases: [v(lie, {}, "pass"), v(nw, {}, "fail"), v(nw, {}, "throw"), v(nw, {}, "pass")] }).results;
  assert.deepEqual(out.map((o) => o.reason), ["version_mismatch_in_file", "health_check_failed_rolled_back", "health_check_failed_rolled_back", "installed"]);
  assert.equal(out[0].floor, 0, "refused before anything was written"); assert.equal(out[1].sha, sha256Hex(Buffer.from(old)), "old agent restored exactly"); assert.equal(out[1].floor, 6, "the failed version is never retried"); assert.equal(out[1].marker, null);
  assert.equal(out[3].marker, "6 0"); assert.equal(fs.readFileSync(script, "utf8"), nw); assert.equal(fs.readFileSync(script + ".prev", "utf8"), old);
});

T("S5-I9 crash-loop gate: a new version that never completes a cycle is rolled back to .prev on the 4th start; no marker = nothing happens", () => {
  const d = tmp(), st = path.join(d, "state"), script = path.join(d, "agent.ps1"); fs.mkdirSync(st); fs.writeFileSync(script, "# new\n"); fs.writeFileSync(script + ".prev", "# old\n"); fs.writeFileSync(path.join(st, "update-pending-health.txt"), "6 0\n");
  const r = drive({ op: "gate", dir: d, state: st, times: 4 }); assert.deepEqual(r.results, ["counted", "counted", "counted", "rolled_back"]); assert.equal(r.scriptSha, sha256Hex(Buffer.from("# old\n"))); assert.equal(r.marker, false);
  assert.deepEqual(drive({ op: "gate", dir: d, state: st, times: 1 }).results, ["none"]);
  fs.writeFileSync(path.join(st, "update-pending-health.txt"), "garbage"); fs.writeFileSync(script, "# bad\n"); assert.deepEqual(drive({ op: "gate", dir: d, state: st, times: 1 }).results, ["rolled_back"], "an unreadable marker is treated as exhausted, not as healthy");
});

T("S5-I10 single instance: a second start while one is running is refused; the lock is free again after release", () => {
  const r = drive({ op: "lock", dir: tmp() }); assert.deepEqual([r.first, r.second, r.afterRelease], [true, false, true]);
});

T("S5-I11 enrolment token: read from the protected file, file wiped BEFORE use (even for a bad token); file+parameter together is refused (and wiped); parameter only still works for manual use; nothing is returned when neither exists", () => {
  const tok = crypto.randomBytes(32).toString("base64url"); const out = drive({ op: "token", dir: tmp(), cases: [{ file: tok }, { file: "bad" }, { file: tok, param: "other" }, { param: tok }, {}] }).results;
  assert.deepEqual(out.map((o) => o.token), [tok, "bad", null, tok, ""]); assert.deepEqual(out.map((o) => o.fileLeft), [false, false, false, false, false]);
});

T("S5-I6 Install-VdUpdate: hash/size/syntax refusals leave the installed script untouched; a good install keeps .prev and raises the version floor", () => {
  const d = tmp(), st = path.join(d, "state"), script = path.join(d, "agent.ps1"), old = "# old agent\n"; fs.writeFileSync(script, old);
  const v = (b, x = {}) => ({ bytesB64: Buffer.from(b).toString("base64"), manifest: { size: Buffer.byteLength(b), sha256: sha256Hex(Buffer.from(b)), version: 6, ...x } });
  const good = "# new agent\n$AgentVersion=6\nWrite-Output 'ok'\n", bad = "$AgentVersion=6\nfunction {{{ \n";
  const out = drive({ op: "install", dir: d, state: st, bytesB64: Buffer.from(good).toString("base64"), cases: [v(good, { size: 3 }), v(good, { sha256: "0".repeat(64) }), v(bad), v(good)] }).results;
  assert.deepEqual(out.map((o) => o.reason), ["size_mismatch", "hash_mismatch", "syntax_error", "installed"]);
  assert.equal(out[2].floor, 0, "refused installs never raise the floor"); assert.equal(out[2].prev, false); assert.equal(out[3].floor, 6); assert.equal(out[3].prev, true);
  assert.equal(fs.readFileSync(script, "utf8"), good); assert.equal(fs.readFileSync(script + ".prev", "utf8"), old); assert.deepEqual(fs.readdirSync(d).filter((n) => n.startsWith(".stage-")), [], "no staged leftovers");
});

test("S5-I7 static: the new Agent has no certificate-validation override, no Invoke-Expression/execution-policy bypass, no http, no network-supplied command text; the old Agent is untouched; the shared core has not drifted", () => {
  const src = fs.readFileSync(AGENT, "utf8");
  for (const [re, why] of [[/ServerCertificateValidationCallback|SkipCertificateCheck|CertificateValidation/i, "cert override"], [/Invoke-Expression|\biex\b/i, "iex"], [/-ExecutionPolicy\s+Bypass/i, "policy bypass"], [/http:\/\/(?!www\.msftconnecttest\.com\/connecttest\.txt)/i, "plain http (only the Microsoft connectivity probe, a read-only measurement, is allowed)"], [/DownloadString|Invoke-Command|Start-Process\s+powershell/i, "remote code"]]) assert.ok(!re.test(src), why);
  assert.equal(spawnSync("node", [path.join(ROOT, "tools/build-device-agent.mjs"), "--check"], { encoding: "utf8" }).status, 0, "generated shared core is current");
  /* Until 2026-12-09 this asserted "no diff against HEAD". The owner explicitly approved (2026-12-10, proposal docs/design/S5-dns-measurement-proposal.md) ADDING the application-path DNS measurement to this file (it is the source of the shared core); the guard now pins the APPROVED version byte for byte, so any other edit still fails. */
  assert.equal(crypto.createHash("sha256").update(fs.readFileSync(path.join(ROOT, "agent/endpoint/VeloDesk-EndpointAgent.ps1"))).digest("hex"), "74a7b2a7d65e35f0f59e1805010ff14c881419a5a5ee16f8393f2827cbd7e5d9", "endpoint Agent / shared core source: only the approved version"); assert.equal(spawnSync("git", ["diff", "--quiet", "HEAD", "--", "public/fix/VeloDesk-Agent.ps1"], { cwd: ROOT }).status, 0, "old Agent (public/fix) unmodified");
  assert.ok(classify({ fixId: "dns", confirmed: { dns: true, sfc: true }, companyAuto: ["dns"] }).category === "automatic" && classify({ fixId: "sfc", confirmed: { dns: true, sfc: true }, companyAuto: ["dns", "sfc"] }).category === "human");
});
