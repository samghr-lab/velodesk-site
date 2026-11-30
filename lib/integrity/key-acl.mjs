/* F7: protection of private-key files on Windows NTFS (and 0600 elsewhere). Fail closed.
   POSIX mode bits mean nothing on NTFS (Node ignores them there), so the Windows decision rests on the file's real DACL (read as SDDL, which is locale-independent),
   never on "mode 600". Real Windows evidence for the failure this closes: a key written under C:\a\_temp inherited Authenticated Users:(M) and Users:(RX) and a standard user READ it.
   Rules:
     FILE  : DACL present, PROTECTED (no inheritance), and every Allow ACE names only an allowed principal (the current user, SYSTEM; admins too when the key is only being USED).
     FOLDER: no principal outside {current user, SYSTEM, Administrators, TrustedInstaller, Creator Owner} may hold a WRITE-class right (write/append/delete-child/delete/WRITE_DAC/WRITE_OWNER),
             because whoever can delete or replace the file can swap the key for their own.
   Creation order: check the folder, create the file EMPTY, lock its ACL, verify, only then write the secret, verify again; any failure deletes the file and refuses. */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";

const ALIAS = { SY: "S-1-5-18", BA: "S-1-5-32-544", BU: "S-1-5-32-545", WD: "S-1-1-0", AU: "S-1-5-11", CO: "S-1-3-0", OW: "S-1-3-4", IU: "S-1-5-4", AN: "S-1-5-7", BG: "S-1-5-32-546", LS: "S-1-5-19", NS: "S-1-5-20", PU: "S-1-5-32-547", SU: "S-1-5-6", NU: "S-1-5-2", RC: "S-1-5-12", LU: "S-1-5-32-559", RD: "S-1-5-32-555", AC: "S-1-15-2-1" };
export const SID_SYSTEM = "S-1-5-18", SID_ADMINS = "S-1-5-32-544", SID_CREATOR_OWNER = "S-1-3-0", SID_OWNER_RIGHTS = "S-1-3-4";
export const SID_TRUSTED_INSTALLER = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
const MASK = { FA: 0x1f01ff, FR: 0x120089, FW: 0x120116, FX: 0x1200a0, GA: 0x10000000, GR: 0x80000000, GW: 0x40000000, GX: 0x20000000, SD: 0x10000, RC: 0x20000, WD: 0x40000, WO: 0x80000 };
const WRITE_BITS = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000 | 0x10000000 | 0x40000000;
const normSid = (s, ctx = {}) => { const t = String(s || "").toUpperCase(); if (ALIAS[t]) return ALIAS[t];
  const m = /^(S-1-5-21-\d+-\d+-\d+)-\d+$/.exec(ctx.currentSid || ""); if (m && t === "LA") return m[1] + "-500"; if (m && t === "LG") return m[1] + "-501"; return t; };   // icacls prints the built-in Administrator account as "LA" (real Windows 11 run)

export function parseRights(r) {
  const s = String(r || "").trim();
  if (/^0x[0-9a-f]+$/i.test(s)) return { mask: Number(BigInt(s) & 0xffffffffn), known: true };
  if (!/^([A-Z]{2})+$/.test(s)) return { mask: 0xffffffff, known: false };   // unparsable => treated as everything
  let m = 0, known = true;
  for (let i = 0; i < s.length; i += 2) { const k = s.slice(i, i + 2); if (k in MASK) m |= MASK[k]; else { known = false; m |= 0xffffffff; } }
  return { mask: m >>> 0, known };
}
export const isWriteClass = (mask) => ((mask >>> 0) & (WRITE_BITS >>> 0)) !== 0;

/* parseSddl("D:PAI(A;;FA;;;SY)(A;ID;0x1200a9;;;BU)") -> { present, protected, aces:[{type,flags,mask,known,sid}] } ; the O:/G:/S: parts are ignored */
export function parseSddl(text, ctx = {}) {
  const t = String(text || "").replace(/^﻿/, "").trim().split(/\r?\n/).map((l) => l.trim()).filter(Boolean).pop() || "";
  const i = t.indexOf("D:"); if (i < 0) return { present: false, protected: false, aces: [], raw: t };
  let rest = t.slice(i + 2); const sacl = rest.indexOf("S:"); if (sacl >= 0) rest = rest.slice(0, sacl);
  const head = rest.match(/^([A-Z]*)/)[1]; const aces = []; let ok = true;
  const re = /\(([^)]*)\)/g; let m;
  while ((m = re.exec(rest))) { const f = m[1].split(";"); if (f.length < 6) { ok = false; continue; }
    const r = parseRights(f[2]); aces.push({ type: f[0], flags: f[1], mask: r.mask, known: r.known, sid: normSid(f[5], ctx) }); }
  return { present: true, protected: /P/.test(head), aces, ok, raw: t };
}

export function evaluateKeyFile(sddl, { allowedSids, currentSid = null }) {
  const p = typeof sddl === "string" ? parseSddl(sddl, { currentSid }) : sddl, problems = []; const allow = new Set([...allowedSids].map(normSid));
  if (!p.present) problems.push("no_dacl");
  else {
    if (!p.ok) problems.push("unparsable_ace");
    if (!p.protected) problems.push("dacl_inherits_from_parent");
    if (p.present && p.aces.length === 0) problems.push("empty_dacl");
    for (const a of p.aces) if (/^(A|OA|XA)$/.test(a.type) && !allow.has(a.sid)) problems.push("foreign_allow:" + a.sid);
  }
  return { ok: problems.length === 0, problems };
}
export function evaluateKeyDir(sddl, { allowedSids, currentSid = null }) {
  const p = typeof sddl === "string" ? parseSddl(sddl, { currentSid }) : sddl, problems = [];
  const trusted = new Set([...allowedSids, SID_SYSTEM, SID_ADMINS, SID_TRUSTED_INSTALLER, SID_CREATOR_OWNER].map(normSid));
  if (!p.present) problems.push("no_dacl");
  else {
    if (!p.ok) problems.push("unparsable_ace");
    for (const a of p.aces) if (/^(A|OA|XA)$/.test(a.type) && !trusted.has(a.sid) && isWriteClass(a.mask)) problems.push("foreign_write:" + a.sid);
  }
  return { ok: problems.length === 0, problems };
}

/* A parent PowerShell 7 session leaves its PSModulePath in the environment; Windows PowerShell 5.1 then cannot load Microsoft.PowerShell.Security ("Set-Acl ... module could not be loaded",
   seen on the windows-2025 runner). Drop it so 5.1 computes its own default. */
const cleanEnv = (extra) => { const e = { ...process.env, ...extra }; for (const k of Object.keys(e)) if (k.toUpperCase() === "PSMODULEPATH") delete e[k]; return e; };

/* icacls /save writes UTF-16LE (with or without a BOM, depending on the Windows build); a plain utf8 decode of it leaves NULs between the letters and "D:" is never found (real Windows 11 run: every folder read as no_dacl). */
export function decodeIcaclsSave(b) {
  if (b.length >= 2 && b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) return b.toString("utf8");
  const nul = b.slice(0, Math.min(b.length, 64)).filter((x) => x === 0).length;
  return nul >= 4 ? b.toString("utf16le") : b.toString("utf8");
}

/* ---- the real Windows API: icacls only, SIDs only (no localised names) ---- */
export function realWindowsApi(run = (c, a, o = {}) => spawnSync(c, a, { encoding: "utf8", windowsHide: true, ...o })) {
  const tmp = () => path.join(os.tmpdir(), "vd-acl-" + process.pid + "-" + Math.random().toString(16).slice(2) + ".txt");
  return {
    currentSid() { const r = run("whoami", ["/user", "/fo", "csv", "/nh"]); const m = /"(S-1-[0-9-]+)"\s*$/.exec((r.stdout || "").trim()); if (r.status !== 0 || !m) throw new Error("cannot determine the current user SID"); return m[1]; },
    getSddl(p) { const f = tmp(); try { const r = run("icacls", [p, "/save", f, "/q"]); if (r.status !== 0) throw new Error("icacls /save failed: " + (r.stderr || r.stdout || "").trim());
        return decodeIcaclsSave(fs.readFileSync(f)); } finally { try { fs.rmSync(f, { force: true }); } catch {} } },
    /* Set-Acl with a brand-new FileSecurity: protected, no inherited entries, exactly {owner, SYSTEM} with FullControl. (icacls /inheritance:r did NOT strip the inherited entries on the real
       Windows 11 run: they were converted to explicit ones, so Administrators/Users/Authenticated Users stayed.) The path and SID travel in environment variables, never in the command text. */
    lockdown(p, sid) {
      if (!/^S-1-[0-9-]+$/.test(sid)) throw new Error("bad SID");
      const script = "$ErrorActionPreference='Stop'; $u=New-Object Security.Principal.SecurityIdentifier($env:VD_ACL_SID); $s=New-Object Security.Principal.SecurityIdentifier('" + SID_SYSTEM + "'); " +
        "$a=New-Object Security.AccessControl.FileSecurity; $a.SetAccessRuleProtection($true,$false); " +
        "foreach($x in $u,$s){ $a.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($x,'FullControl','Allow'))) }; Set-Acl -LiteralPath $env:VD_ACL_PATH -AclObject $a";
      const r = run("powershell.exe", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script], { env: cleanEnv({ VD_ACL_PATH: p, VD_ACL_SID: sid }) });
      if (r.status !== 0) throw new Error("Set-Acl lockdown failed: " + (r.stderr || r.stdout || "").trim());
    },
  };
}

const creatorSet = (me) => [me, SID_SYSTEM];   // who may appear on a NEW key file: its owner and SYSTEM, nobody else (not even Administrators)

/* Create <dir>/<name> holding `content` with a protected ACL. Throws (and leaves NO file) when protection is insufficient. */
export function writeProtectedKey(dir, name, content, { platform = process.platform, api = null, stat = fs.statSync } = {}) {
  const file = path.join(dir, name);
  if (platform !== "win32") { fs.mkdirSync(dir, { recursive: true }); fs.writeFileSync(file, content, { mode: 0o600 }); fs.chmodSync(file, 0o600);
    if ((stat(file).mode & 0o077) !== 0) { fs.rmSync(file, { force: true }); throw new Error("key_file_not_owner_only"); } return { file, platform }; }
  const w = api || realWindowsApi(); let created = false;
  const fail = (why) => { if (created) { try { fs.rmSync(file, { force: true }); } catch {} } throw new Error("key_protection_insufficient: " + why); };
  let me; try { me = w.currentSid(); } catch (e) { fail("current_user_unknown: " + e.message); }
  fs.mkdirSync(dir, { recursive: true });
  let d; try { d = evaluateKeyDir(w.getSddl(dir), { allowedSids: [me], currentSid: me }); } catch (e) { fail("folder_acl_unreadable: " + e.message); }
  if (!d.ok) fail("folder " + d.problems.join(","));
  fs.writeFileSync(file, "", { flag: "wx" }); created = true;                       // empty first: the secret never sits in a file with an inherited ACL
  try { w.lockdown(file, me); } catch (e) { fail("lockdown: " + e.message); }
  let f1; try { f1 = evaluateKeyFile(w.getSddl(file), { allowedSids: creatorSet(me), currentSid: me }); } catch (e) { fail("file_acl_unreadable: " + e.message); }
  if (!f1.ok) fail("file " + f1.problems.join(","));
  fs.writeFileSync(file, content);
  let f2; try { f2 = evaluateKeyFile(w.getSddl(file), { allowedSids: creatorSet(me), currentSid: me }); } catch (e) { fail("file_acl_unreadable_after_write: " + e.message); }
  if (!f2.ok) fail("file_after_write " + f2.problems.join(","));
  return { file, platform, owner: me };
}

/* Before USING a key file (signing): refuse a key that others can read or replace. Administrators may hold access here (a key made by an elevated shell). No bypass. */
export function assertKeyUsable(file, { platform = process.platform, api = null } = {}) {
  if (platform !== "win32") { const m = fs.statSync(file).mode & 0o077; if (m !== 0) throw new Error("key_file_not_owner_only (mode " + (fs.statSync(file).mode & 0o777).toString(8) + ")"); return true; }
  const w = api || realWindowsApi(); let me, f, d;
  try { me = w.currentSid(); f = evaluateKeyFile(w.getSddl(file), { allowedSids: [me, SID_SYSTEM, SID_ADMINS], currentSid: me }); d = evaluateKeyDir(w.getSddl(path.dirname(file)), { allowedSids: [me], currentSid: me }); }
  catch (e) { throw new Error("key_protection_unverifiable: " + e.message); }
  if (!f.ok) throw new Error("key_file_acl: " + f.problems.join(","));
  if (!d.ok) throw new Error("key_folder_acl: " + d.problems.join(","));
  return true;
}
