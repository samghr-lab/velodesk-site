/* tools/win-vm-test/fake-dns.mjs: the reversible DNS fault used by the Windows dns-repair evidence. Linux test of the tool only (NOT a Windows DNS client test). */
import test from "node:test"; import assert from "node:assert/strict"; import dgram from "node:dgram"; import { spawn } from "node:child_process"; import fs from "node:fs"; import os from "node:os"; import path from "node:path"; import { fileURLToPath } from "node:url";
const TOOL = path.join(path.dirname(path.dirname(fileURLToPath(import.meta.url))), "tools/win-vm-test/fake-dns.mjs");
const q = (name, id = 0x1234) => { const h = Buffer.from([id >> 8, id & 255, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]); const lab = Buffer.concat(name.split(".").map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l)]))); return Buffer.concat([h, lab, Buffer.from([0, 0, 1, 0, 1])]); };
const ask = (port, pkt) => new Promise((res, rej) => { const c = dgram.createSocket("udp4"), t = setTimeout(() => { c.close(); rej(new Error("timeout")); }, 5000); c.on("message", (m) => { clearTimeout(t); c.close(); res(m); }); c.send(pkt, port, "127.0.0.1"); });
test("S5-D1 fake DNS: pass forwards, nx answers NXDOMAIN with a 600 s SOA for the probe names only, slow delays, other names always forwarded", async () => {
  const up = dgram.createSocket("udp4"); up.on("message", (m, r) => { const a = Buffer.from(m); a[2] = 0x81; a[3] = 0x80; a[7] = 1; up.send(Buffer.concat([a, Buffer.from([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4])]), r.port, r.address); }); await new Promise((r) => up.bind(0, "127.0.0.1", r));
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "vd-dns-")), mf = path.join(d, "mode.txt"); fs.writeFileSync(mf, "pass"); const p = spawn("node", [TOOL, "--port", "15353", "--upstream", "127.0.0.1", "--upstream-port", String(up.address().port), "--mode-file", mf, "--names", "microsoft.com"], { stdio: "ignore" });
  try {
    await new Promise((r) => setTimeout(r, 600)); let a = await ask(15353, q("microsoft.com")); assert.equal(a[3] & 15, 0); assert.equal(a.readUInt16BE(6), 1, "forwarded answer");
    fs.writeFileSync(mf, "nx"); a = await ask(15353, q("microsoft.com", 0x4321)); assert.equal(a.readUInt16BE(0), 0x4321); assert.equal(a[3] & 15, 3, "NXDOMAIN"); assert.equal(a.readUInt16BE(6), 0); assert.equal(a.readUInt16BE(8), 1, "SOA in the authority section"); assert.equal(a.readUInt32BE(a.length - 4), 600, "negative TTL 600");
    a = await ask(15353, q("example.org")); assert.equal(a[3] & 15, 0, "non-probe names are forwarded even in nx mode");
    fs.writeFileSync(mf, "slow:700"); const t0 = Date.now(); a = await ask(15353, q("microsoft.com")); assert.ok(Date.now() - t0 >= 650 && (a[3] & 15) === 0, "slow forwards after the delay");
  } finally { p.kill(); up.close(); fs.rmSync(d, { recursive: true, force: true }); }
});
