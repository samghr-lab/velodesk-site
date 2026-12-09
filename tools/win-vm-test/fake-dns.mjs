/* TEST-ONLY DNS server for the dns-repair evidence (W7-1): a measurable, reversible DNS fault.
   mode file content: "pass" = forward to the upstream, "nx" = answer NXDOMAIN (with a 600 s SOA so the Windows DNS client caches the NEGATIVE answer) for the probe names, "slow:<ms>" = forward after a delay.
   Names other than the probe names are always forwarded. Loopback only. usage: node fake-dns.mjs --port 53 --upstream 168.63.129.16 --mode-file m.txt --names a.com,b.org */
import dgram from "node:dgram"; import fs from "node:fs";
const arg = (n, d) => { const i = process.argv.indexOf("--" + n); return i > 0 ? process.argv[i + 1] : d; };
const port = Number(arg("port", 53)), up = arg("upstream"), upPort = Number(arg("upstream-port", 53)), modeFile = arg("mode-file"), names = new Set(String(arg("names", "")).toLowerCase().split(",").filter(Boolean));
if (!up || !modeFile) { console.error("usage: --upstream ip --mode-file file [--port 53] [--names a,b]"); process.exit(2); }
const mode = () => { try { return fs.readFileSync(modeFile, "utf8").trim() || "pass"; } catch { return "pass"; } };
function parseName(b) { let o = 12, parts = []; while (o < b.length && b[o] !== 0) { const l = b[o]; if (l > 63 || o + 1 + l > b.length) return null; parts.push(b.slice(o + 1, o + 1 + l).toString("ascii")); o += 1 + l; } return o < b.length ? { name: parts.join(".").toLowerCase(), end: o + 1 + 4 } : null; }
function nxdomain(q, end) {
  const h = Buffer.alloc(12); q.copy(h, 0, 0, 2); h.writeUInt16BE(0x8183, 2); h.writeUInt16BE(1, 4); h.writeUInt16BE(0, 6); h.writeUInt16BE(1, 8); h.writeUInt16BE(0, 10);
  const soa = Buffer.concat([Buffer.from([0xc0, 0x0c, 0, 6, 0, 1]), Buffer.from([0, 0, 0x02, 0x58]), Buffer.from([0, 22]), Buffer.from([0, 0]), Buffer.from([0, 0, 0, 1, 0, 0, 0x0e, 0x10, 0, 0, 0x02, 0x58, 0, 0, 0x70, 0x80, 0, 0, 0x02, 0x58])]);   // rdata: mname "" , rname "" , serial 1, refresh 3600, retry 600, expire 28800, minimum 600
  return Buffer.concat([h, q.slice(12, end), soa]);
}
const s = dgram.createSocket("udp4"); const stats = { nx: 0, forwarded: 0, slow: 0 };
function forward(q, rinfo, delay) { const u = dgram.createSocket("udp4"); const t = setTimeout(() => u.close(), 4000); u.on("message", (m) => { setTimeout(() => { s.send(m, rinfo.port, rinfo.address); }, delay); clearTimeout(t); setTimeout(() => u.close(), delay + 50); }); u.on("error", () => { clearTimeout(t); try { u.close(); } catch {} }); u.send(q, upPort, up); }
s.on("message", (q, rinfo) => {
  const p = parseName(q); const m = mode(), probe = p && names.has(p.name);
  if (probe && m === "nx") { stats.nx++; return s.send(nxdomain(q, p.end), rinfo.port, rinfo.address); }
  if (probe && m.startsWith("slow:")) { stats.slow++; return forward(q, rinfo, Math.min(Number(m.split(":")[1]) || 0, 60000)); }
  stats.forwarded++; forward(q, rinfo, 0);
});
s.on("error", (e) => { console.error("fake-dns error " + e.message); process.exit(1); });
s.bind(port, "127.0.0.1", () => console.log("fake dns ready " + JSON.stringify({ port: s.address().port, upstream: up, names: [...names] })));
setInterval(() => fs.writeFileSync(modeFile + ".stats", JSON.stringify(stats)), 1000).unref();
