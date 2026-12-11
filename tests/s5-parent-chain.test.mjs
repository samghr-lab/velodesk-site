/* S5 (security review 2026-12-11): the installer must not trust a parent directory that a standard user controls. [simulated: pure functions through pwsh; the real ACL walk (Assert-VdParentsTrusted) is NOT tested on Windows] */
import test from "node:test"; import assert from "node:assert/strict"; import fs from "node:fs"; import os from "node:os"; import path from "node:path"; import { spawnSync } from "node:child_process";
const ROOT = path.resolve(import.meta.dirname, ".."), IDRV = path.join(ROOT, "agent/device/tests/Drive-Installer.ps1"), INST = path.join(ROOT, "agent/device/Install-VeloDeskDeviceAgent.ps1");
const PWSH = "pwsh", have = spawnSync(PWSH, ["-NoProfile", "-Command", "1"]).status === 0;
const run = (c) => { const f = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "pc-")), "c.json"); fs.writeFileSync(f, JSON.stringify(c)); const r = spawnSync(PWSH, ["-NoProfile", "-File", IDRV, "-CasePath", f], { encoding: "utf8", env: { ...process.env, DOTNET_SYSTEM_GLOBALIZATION_INVARIANT: "1" } }); assert.equal(r.status, 0, r.stderr); return JSON.parse(r.stdout).results; };
const SYS = "S-1-5-18", ADM = "S-1-5-32-544", USERS = "S-1-5-32-545", ME = "S-1-5-21-1-2-3-1001";
test("S5-PC1 chain = ancestors strictly below the safe root, top-down; none for a direct child of the root", (t) => {
  if (!have) return t.skip("no pwsh"); const roots = ["C:\\ProgramData", "C:\\Program Files"];
  const r = run({ op: "parents", cases: [{ dir: "C:\\ProgramData\\VeloDesk\\device", roots }, { dir: "C:\\ProgramData\\a\\b\\c", roots }, { dir: "C:\\ProgramData\\x", roots }, { dir: "C:\\Program Files\\VeloDesk\\DeviceAgent", roots }] });
  assert.deepEqual(r.map((x) => x.chain), [["C:\\ProgramData\\VeloDesk"], ["C:\\ProgramData\\a", "C:\\ProgramData\\a\\b"], [], ["C:\\Program Files\\VeloDesk"]]); });
test("S5-PC2 a parent owned by a standard user, or granting anyone else write/delete-child/WRITE_DAC/owner rights, is refused; read-only for Users and full control for SYSTEM/Admins is fine", (t) => {
  if (!have) return t.skip("no pwsh"); const W = 0x2, AP = 0x4, DC = 0x40, DAC = 0x40000, RD = 0x120089, FC = 0x1F01FF;
  const cases = [{ owner: ADM, rows: [{ sid: SYS, rights: FC, type: "Allow" }, { sid: ADM, rights: FC, type: "Allow" }, { sid: USERS, rights: RD, type: "Allow" }] },
    { owner: ME, rows: [{ sid: SYS, rights: FC, type: "Allow" }] }, { owner: ADM, rows: [{ sid: USERS, rights: W, type: "Allow" }] }, { owner: ADM, rows: [{ sid: ME, rights: DC, type: "Allow" }] },
    { owner: ADM, rows: [{ sid: USERS, rights: DAC, type: "Allow" }] }, { owner: ADM, rows: [{ sid: USERS, rights: AP, type: "Allow" }] }, { owner: ADM, rows: [{ sid: USERS, rights: W, type: "Deny" }] }];
  const r = run({ op: "parentacl", cases }).map((x) => x.problem);
  assert.equal(r[0], null); assert.match(r[1], /parent_unexpected_owner/); assert.match(r[2], /parent_foreign_write_access/); assert.match(r[3], /parent_foreign_write_access/); assert.match(r[4], /parent_foreign_write_access/); assert.match(r[5], /parent_foreign_write_access/); assert.equal(r[6], null); });
test("S5-PC3 static: both directories get the parent check BEFORE any leaf is locked, a reparse point in the chain throws, and a failed check aborts the install", () => {
  const s = fs.readFileSync(INST, "utf8"); assert.ok(s.search(/Assert-VdParentsTrusted \$plan\.installDir; Assert-VdParentsTrusted \$plan\.dataDir/) < s.search(/Set-VdLockedAcl \$plan\.installDir; Set-VdLockedAcl \$plan\.dataDir/));
  assert.match(s, /reparse point in parent chain/); assert.match(s, /throw "untrusted parent directory/); });
