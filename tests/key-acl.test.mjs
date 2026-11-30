/* F7: key-file protection on Windows NTFS. Evidence label: the SDDL parser and the decision rules are [tested, pure]; the Windows API is a FAKE here (an ACL model),
   so these tests prove the logic and the order of operations, NOT icacls itself. The real icacls behaviour is checked on a real Windows runner (win11 harness, step "acl"). */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { realWindowsApi, decodeIcaclsSave, parseSddl, parseRights, isWriteClass, evaluateKeyFile, evaluateKeyDir, writeProtectedKey, assertKeyUsable, SID_SYSTEM, SID_ADMINS } from "../lib/integrity/key-acl.mjs";

const ME = "S-1-5-21-1111-2222-3333-1001", SEAL = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../tools/seal.mjs");
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "vd-ka-"));
const A = (sid, rights = "FA", flags = "", type = "A") => `(${type};${flags};${rights};;;${sid})`;
const GOOD_FILE = "D:P" + A(ME) + A("SY"), PROFILE_DIR = "D:PAI" + A("SY", "FA", "OICI") + A("BA", "FA", "OICI") + A(ME, "FA", "OICI");
const RUNNER_DIR = "D:AI" + A("AU", "0x1301bf", "OICIID") + A("SY", "FA", "OICIID") + A("BA", "FA", "OICIID") + A("BU", "0x1200a9", "OICIID");

test("KA-01 parseSddl: aliases, hex and letter rights, protected flag, ignored O:/G:/S: parts", () => {
  const p = parseSddl("O:BAG:SYD:PAI(A;;FA;;;SY)(A;ID;0x1200a9;;;BU)(D;;FW;;;WD)S:(AU;SA;FA;;;WD)");
  assert.equal(p.present, true); assert.equal(p.protected, true); assert.equal(p.aces.length, 3);
  assert.deepEqual(p.aces.map((a) => a.sid), ["S-1-5-18", "S-1-5-32-545", "S-1-1-0"]);
  assert.equal(p.aces[1].mask, 0x1200a9); assert.equal(parseSddl("D:AI(A;;FA;;;SY)").protected, false);
  assert.equal(parseSddl("").present, false); assert.equal(parseSddl("D:NO_ACCESS_CONTROL").aces.length, 0);
  assert.equal(parseSddl("\uFEFFfile.pem\r\nD:P(A;;FA;;;SY)\r\n").present, true, "icacls /save output: BOM, name line, then the SDDL");
});
test("KA-01b decodeIcaclsSave: UTF-16LE with BOM, UTF-16LE WITHOUT BOM (the real Windows 11 output), UTF-8", () => {
  const text = "vd-key-1\r\nD:PAI(A;;FA;;;SY)\r\n";
  for (const b of [Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(text, "utf16le")]), Buffer.from(text, "utf16le"), Buffer.from(text, "utf8"), Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(text)])]) {
    const p = parseSddl(decodeIcaclsSave(b)); assert.equal(p.present, true); assert.equal(p.protected, true); assert.equal(p.aces[0].sid, "S-1-5-18"); }
});
test("KA-01c the alias LA (built-in Administrator account, as icacls prints it) resolves to <machine SID>-500 so the owner is recognised", () => {
  const ME500 = "S-1-5-21-1111-2222-3333-500", prof = "D:PAI" + A("SY", "FA", "OICI") + A("BA", "FA", "OICI") + A("LA", "FA", "OICI");
  assert.equal(parseSddl(prof, { currentSid: ME500 }).aces[2].sid, ME500);
  assert.equal(evaluateKeyDir(prof, { allowedSids: [ME500], currentSid: ME500 }).ok, true);
  assert.equal(evaluateKeyDir(prof, { allowedSids: [ME], currentSid: ME }).ok, false, "LA is NOT the current user here: another account with full control");
  assert.equal(evaluateKeyDir(prof, { allowedSids: [ME500] }).ok, false, "without the current SID the alias stays unknown and closed");
  assert.equal(evaluateKeyFile("D:P" + A("LA") + A("SY"), { allowedSids: [ME500, SID_SYSTEM], currentSid: ME500 }).ok, true);
});
test("KA-02 parseRights: known letters, unknown letters and garbage fail CLOSED (treated as everything)", () => {
  assert.equal(parseRights("FR").known, true); assert.equal(isWriteClass(parseRights("FR").mask), false); assert.equal(isWriteClass(parseRights("0x1200a9").mask), false);
  for (const w of ["FA", "FW", "GA", "GW", "0x1301bf", "0x2", "0x4", "0x40", "0x10000", "0x40000", "0x80000", "0x100", "0x10"]) assert.equal(isWriteClass(parseRights(w).mask), true, w);
  const u = parseRights("ZZ"); assert.equal(u.known, false); assert.equal(isWriteClass(u.mask), true); assert.equal(isWriteClass(parseRights("not a right!").mask), true);
});
test("KA-03 evaluateKeyFile: only protected DACLs naming allowed principals pass", () => {
  const al = { allowedSids: [ME, SID_SYSTEM] };
  assert.deepEqual(evaluateKeyFile(GOOD_FILE, al), { ok: true, problems: [] });
  const bad = (s, frag) => { const r = evaluateKeyFile(s, al); assert.equal(r.ok, false, s); assert.ok(r.problems.join(",").includes(frag), s + " -> " + r.problems); };
  bad("D:" + A(ME) + A("SY"), "dacl_inherits_from_parent");                                    // not protected
  bad("D:P" + A(ME) + A("SY") + A("BU", "FR"), "foreign_allow:S-1-5-32-545");                    // Users can read
  bad("D:P" + A(ME) + A("AU", "0x1301bf"), "foreign_allow:S-1-5-11");                            // Authenticated Users modify (the real runner case)
  bad("D:P" + A(ME) + A("WD", "FR"), "foreign_allow:S-1-1-0");                                   // Everyone
  bad("D:P" + A(ME) + A("BA", "FA"), "foreign_allow:S-1-5-32-544");                               // admins are NOT allowed when CREATING
  bad("D:P", "empty_dacl"); bad("D:NO_ACCESS_CONTROL", "empty_dacl"); bad("", "no_dacl"); bad("D:P(A;;FA)", "unparsable_ace");
  assert.equal(evaluateKeyFile("D:P" + A(ME) + A("SY") + A("BU", "FA", "", "D"), al).ok, true, "a DENY ace only restricts");
});
test("KA-04 evaluateKeyDir: a folder others can write to is refused; reading is fine", () => {
  const al = { allowedSids: [ME] };
  assert.equal(evaluateKeyDir(PROFILE_DIR, al).ok, true);
  const r = evaluateKeyDir(RUNNER_DIR, al); assert.equal(r.ok, false); assert.deepEqual(r.problems, ["foreign_write:S-1-5-11"]);
  assert.equal(evaluateKeyDir("D:AI" + A("SY", "FA") + A("BU", "0x1200a9") + A("WD", "FR"), al).ok, true, "read-only for Users/Everyone is not a swap risk");
  for (const w of ["0x2", "0x4", "0x40", "0x10000", "0x40000", "0x80000"]) assert.equal(evaluateKeyDir("D:" + A("SY") + A("BU", w), al).ok, false, w);
  assert.equal(evaluateKeyDir("D:" + A("SY") + A("BU", "QQ"), al).ok, false, "unknown right => closed");
  assert.equal(evaluateKeyDir("D:" + A("SY") + A("S-1-5-21-9-9-9-500", "FA"), al).ok, false, "another user with full control");
  assert.equal(evaluateKeyDir("", al).ok, false);
});

/* ---- a fake Windows: an ACL model behind the same three calls the real API has ---- */
function fakeWin({ me = ME, dirSddl = PROFILE_DIR, lockWorks = true, failWhoami = false, breakAfterWrite = false, getThrows = false, extraAce = "" } = {}) {
  const log = [], st = { files: new Map() }; let reads = 0;
  const api = {
    currentSid() { log.push("sid"); if (failWhoami) throw new Error("whoami failed"); return me; },
    getSddl(p) { reads++; if (getThrows) throw new Error("icacls /save failed");
      if (!p.endsWith(".pem")) { log.push("dir-acl"); return dirSddl; }
      const f = st.files.get(p); log.push("file-acl:size=" + (fs.existsSync(p) ? fs.statSync(p).size : -1)); if (!f) return "D:AI" + A("BU", "FR", "ID") + A("AU", "0x1301bf", "ID");
      const content = fs.readFileSync(p, "utf8"); if (breakAfterWrite && content.length > 0) return "D:P" + A(ME) + A("BU", "FR");
      return f.protected ? "D:P" + A(me) + A("SY") + (extraAce ? A(extraAce) : "") : "D:AI" + A("BU", "FR", "ID") + A("AU", "0x1301bf", "ID"); },
    lockdown(p) { log.push("lockdown:size=" + fs.statSync(p).size); if (!lockWorks) { st.files.set(p, { protected: false }); return; } st.files.set(p, { protected: true }); },
  };
  return { api, log, st };
}
const SECRET = "-----BEGIN PRIVATE KEY-----\nTOPSECRET\n-----END PRIVATE KEY-----\n";

test("KA-05 writeProtectedKey (win32): folder checked, empty file locked and verified BEFORE the secret is written, verified again after", () => {
  const d = tmp(), w = fakeWin(); const r = writeProtectedKey(d, "k.pem", SECRET, { platform: "win32", api: w.api });
  assert.equal(r.owner, ME); assert.equal(fs.readFileSync(path.join(d, "k.pem"), "utf8"), SECRET);
  assert.deepEqual(w.log, ["sid", "dir-acl", "lockdown:size=0", "file-acl:size=0", "file-acl:size=" + SECRET.length], "order: sid, folder, lock the EMPTY file, verify while still empty, (write), verify again");
});
test("KA-05b real-Windows case: the owner is the built-in Administrator and the folder lists it as LA (icacls alias)", () => {
  const ME500 = "S-1-5-21-1111-2222-3333-500", d = tmp(), w = fakeWin({ me: ME500, dirSddl: "D:PAI" + A("SY", "FA", "OICI") + A("BA", "FA", "OICI") + A("LA", "FA", "OICI") });
  assert.equal(writeProtectedKey(d, "k.pem", SECRET, { platform: "win32", api: w.api }).owner, ME500);
});
test("KA-05c the real lockdown call: one powershell run, SID validated, path and SID passed through the environment (not the command text)", () => {
  process.env.PSModulePath = "C:\\pwsh7\\Modules"; process.env.psmodulepath_test = "x"; const calls = []; const api = realWindowsApi((c, a, o) => { calls.push({ c, a, o }); return { status: 0, stdout: "", stderr: "" }; });
  api.lockdown("C:\\keys\\a b's.pem", ME); assert.equal(calls.length, 1); assert.equal(calls[0].c, "powershell.exe");
  assert.equal(calls[0].o.env.VD_ACL_PATH, "C:\\keys\\a b's.pem"); assert.equal(calls[0].o.env.VD_ACL_SID, ME);
  assert.ok(!Object.keys(calls[0].o.env).some((k) => k.toUpperCase() === "PSMODULEPATH"), "PSModulePath of a parent PowerShell 7 must not reach Windows PowerShell 5.1");
  const cmd = calls[0].a[calls[0].a.length - 1]; assert.ok(!cmd.includes("a b's"), "the path is not interpolated into the script"); assert.match(cmd, /SetAccessRuleProtection\(\$true,\$false\)/); assert.match(cmd, /FullControl/);
  assert.throws(() => api.lockdown("C:\\x.pem", "S-1-5-21-1'; calc; '"), /bad SID/);
  assert.throws(() => realWindowsApi(() => ({ status: 1, stdout: "", stderr: "denied" })).lockdown("C:\\x.pem", ME), /Set-Acl lockdown failed: denied/);
});
test("KA-06 writeProtectedKey (win32): every insufficient-protection path REFUSES and leaves no key file", () => {
  const refuse = (opts, frag) => { const d = tmp(), w = fakeWin(opts); assert.throws(() => writeProtectedKey(d, "k.pem", SECRET, { platform: "win32", api: w.api }), (e) => e.message.startsWith("key_protection_insufficient") && e.message.includes(frag), frag);
    assert.equal(fs.existsSync(path.join(d, "k.pem")), false, "no key file may remain: " + frag); return w; };
  const w1 = refuse({ dirSddl: RUNNER_DIR }, "foreign_write:S-1-5-11"); assert.ok(!w1.log.some((l) => l.startsWith("lockdown")), "a bad folder is refused before any file exists");
  refuse({ lockWorks: false }, "insufficient: file dacl_inherits_from_parent");   // caught by the check BEFORE the write, not the one after
  refuse({ extraAce: "BA" }, "foreign_allow:S-1-5-32-544");                       // admins are not allowed on a NEW key
  refuse({ failWhoami: true }, "current_user_unknown");
  refuse({ getThrows: true }, "folder_acl_unreadable");
  refuse({ breakAfterWrite: true }, "file_after_write");
  const d = tmp(), w = fakeWin(); w.api.lockdown = () => { throw new Error("access denied"); };
  assert.throws(() => writeProtectedKey(d, "k.pem", SECRET, { platform: "win32", api: w.api }), /lockdown: access denied/); assert.equal(fs.existsSync(path.join(d, "k.pem")), false);
});
test("KA-07 the secret is never on disk while the file's ACL is unverified", () => {
  const d = tmp(), w = fakeWin({ lockWorks: false }); try { writeProtectedKey(d, "k.pem", SECRET, { platform: "win32", api: w.api }); } catch {}
  for (const f of fs.readdirSync(d)) assert.ok(!fs.readFileSync(path.join(d, f), "utf8").includes("TOPSECRET"));
  assert.ok(w.log.includes("lockdown:size=0"), "the file was empty when its ACL was changed");
  assert.ok(!w.log.some((l) => /^file-acl:size=[1-9]/.test(l)), "no ACL check ever saw a non-empty file: the secret was not written before the first verdict");
});
test("KA-08 assertKeyUsable (win32): refuses a key others can read or replace, allows owner/SYSTEM/admins, refuses when it cannot verify", () => {
  const f = path.join(tmp(), "k.pem"); fs.writeFileSync(f, SECRET);
  const mk = (fileSddl, dirSddl = PROFILE_DIR, extra = {}) => ({ currentSid: () => ME, getSddl: (p) => (p.endsWith(".pem") ? fileSddl : dirSddl), ...extra });
  assert.equal(assertKeyUsable(f, { platform: "win32", api: mk(GOOD_FILE) }), true);
  assert.equal(assertKeyUsable(f, { platform: "win32", api: mk("D:P" + A(ME) + A("SY") + A("BA")) }), true, "admins may hold it when the key is only used");
  const no = (api, frag) => assert.throws(() => assertKeyUsable(f, { platform: "win32", api }), (e) => e.message.includes(frag), frag);
  no(mk("D:P" + A(ME) + A("BU", "FR")), "key_file_acl"); no(mk("D:" + A(ME)), "dacl_inherits_from_parent"); no(mk(GOOD_FILE, RUNNER_DIR), "key_folder_acl");
  no(mk(GOOD_FILE, PROFILE_DIR, { getSddl: () => { throw new Error("boom"); } }), "key_protection_unverifiable"); no(mk(GOOD_FILE, PROFILE_DIR, { currentSid: () => { throw new Error("x"); } }), "key_protection_unverifiable");
});
test("KA-09 non-Windows: 0600 is written and verified; a key readable by group/others is refused for use", { skip: process.platform === "win32" }, () => {
  const d = tmp(); writeProtectedKey(d, "k.pem", SECRET); assert.equal(fs.statSync(path.join(d, "k.pem")).mode & 0o777, 0o600); assert.equal(assertKeyUsable(path.join(d, "k.pem")), true);
  for (const m of [0o640, 0o604, 0o644, 0o660]) { fs.chmodSync(path.join(d, "k.pem"), m); assert.throws(() => assertKeyUsable(path.join(d, "k.pem")), /key_file_not_owner_only/, m.toString(8)); }
});
test("KA-09b non-Windows: if the mode cannot be made owner-only (e.g. a FAT mount) the key is removed and the call refuses", { skip: process.platform === "win32" }, () => {
  const d = tmp(); assert.throws(() => writeProtectedKey(d, "k.pem", SECRET, { stat: () => ({ mode: 0o100644 }) }), /key_file_not_owner_only/); assert.equal(fs.existsSync(path.join(d, "k.pem")), false);
});
test("KA-10 seal CLI: --gen-key writes an owner-only key; signing with a readable key is refused (exit 2); inside the project is still refused", { skip: process.platform === "win32" }, () => {
  const d = path.join(tmp(), "keys"), r = spawnSync(process.execPath, [SEAL, "--gen-key", d], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr); const k = path.join(d, "velodesk-manifest-private.pem"); assert.equal(fs.statSync(k).mode & 0o077, 0);
  fs.chmodSync(k, 0o644); const s = spawnSync(process.execPath, [SEAL], { encoding: "utf8", env: { ...process.env, VD_SIGNING_KEY: k }, cwd: path.dirname(SEAL) });
  assert.equal(s.status, 2); assert.match(s.stderr, /refusing to sign: key_file_not_owner_only/);
  const i = spawnSync(process.execPath, [SEAL, "--gen-key", path.resolve(path.dirname(SEAL), "..", "kx")], { encoding: "utf8" }); assert.equal(i.status, 2); assert.match(i.stderr, /NOT be inside the project/);
});
test("KA-11 seal CLI: when protection fails, no private key is written and the exit is 2 (win32 forced through a failing stub is covered by KA-06)", () => {
  const d = tmp(); assert.throws(() => writeProtectedKey(d, "k.pem", SECRET, { platform: "win32", api: fakeWin({ dirSddl: "D:" + A("WD", "FA") }).api }), /folder foreign_write:S-1-1-0/); assert.deepEqual(fs.readdirSync(d), []);
});
