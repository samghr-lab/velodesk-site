/* S5: the Agent's bounded HTTP client (Send-VdHttp) against a local Node server, driven through PowerShell 7 on LINUX. Not a Windows/.NET Framework (PS 5.1) test, and not TLS. */
import test from "node:test"; import assert from "node:assert/strict"; import http from "node:http"; import zlib from "node:zlib"; import fs from "node:fs"; import os from "node:os"; import path from "node:path"; import { spawn, spawnSync } from "node:child_process"; import { fileURLToPath } from "node:url";
const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url))), DRV = path.join(ROOT, "agent/device/tests/Drive-DeviceAgent.ps1");
import { PWSH } from "./helpers/ps-host.mjs";
if (!PWSH && process.env.VELODESK_REQUIRE_PWSH) throw new Error("VELODESK_REQUIRE_PWSH is set but pwsh 7 was not found");
const T = (n, fn) => test(n, { skip: PWSH ? false : "pwsh 7 not available: HTTP bounds NOT verified" }, fn);
function driveAsync(c) { return new Promise((res, rej) => { const d = fs.mkdtempSync(path.join(os.tmpdir(), "vd-http-")), f = path.join(d, "c.json"); fs.writeFileSync(f, JSON.stringify(c)); const p = spawn(PWSH, ["-NoProfile", "-File", DRV, "-CasePath", f], { env: { ...process.env, DOTNET_SYSTEM_GLOBALIZATION_INVARIANT: "1" } }); let o = "", e = ""; p.stdout.on("data", (b) => (o += b)); p.stderr.on("data", (b) => (e += b)); p.on("close", (code) => (code === 0 ? res(JSON.parse(o)) : rej(new Error(e + o)))); }); }
const sent = { n: 0, last: "" };
const server = () => new Promise((r) => { const s = http.createServer((q, a) => { let body = ""; q.on("data", (b) => (body += b)); q.on("end", () => { const u = q.url; sent.last = body;
  if (u === "/small") { a.writeHead(200, { "content-type": "application/json" }); return a.end('{"ok":true}'); }
  if (u.startsWith("/exact/")) { a.writeHead(200); return a.end("x".repeat(Number(u.split("/")[2]))); }
  if (u === "/chunked-huge") { a.writeHead(200); const t = setInterval(() => { sent.n += 65536; if (!a.write("y".repeat(65536))) return; if (sent.n > 300_000_000) { clearInterval(t); a.end(); } }, 0); a.on("close", () => clearInterval(t)); return; }
  if (u === "/lying") { a.writeHead(200, { "content-length": "100" }); return a.end("z".repeat(100)); }
  if (u === "/declared-huge") { a.writeHead(200, { "content-length": "999999999" }); return a.end("q"); }
  if (u === "/gzip") { a.writeHead(200, { "content-encoding": "gzip" }); return a.end(zlib.gzipSync("a".repeat(100_000))); }
  if (u === "/redirect") { a.writeHead(302, { location: "http://127.0.0.1:1/evil" }); return a.end(); }
  if (u.startsWith("/errn/")) { a.writeHead(500); return a.end("e".repeat(Number(u.split("/")[2]))); }
  if (u === "/err-huge") { a.writeHead(500); return a.end("e".repeat(400_000)); }
  if (u === "/drip") { a.writeHead(200); const t = setInterval(() => a.write("d"), 100); a.on("close", () => clearInterval(t)); return; }
  if (u === "/badutf8") { a.writeHead(200); return a.end(Buffer.from([0xc3, 0x28])); }
  a.writeHead(404); a.end("{}"); }); }); s.listen(0, "127.0.0.1", () => r(s)); });

T("S5-H5 bounded response: at-cap ok, cap+1 refused; a chunked endless stream is cut at the cap (server stops being read); declared-huge refused up front; gzip refused; redirects are not followed; huge error bodies are capped too; slow-drip hits the deadline; invalid UTF-8 refused", async () => {
  const s = await server(), base = "http://127.0.0.1:" + s.address().port, c = (p, cap = 65536, deadlineMs = 60000) => ({ url: base + p, body: "{}", cap, deadlineMs });
  try {
    const r = (await driveAsync({ op: "http", cases: [c("/small"), c("/exact/65536"), c("/exact/65537"), c("/chunked-huge"), c("/lying"), c("/declared-huge"), c("/gzip"), c("/redirect"), c("/err-huge"), c("/drip", 65536, 1500), c("/badutf8"), c("/missing")] })).results;
    const by = (i) => { const x = [r[i].status, r[i].reason]; if (r[i].detail) x.push(r[i].detail); return x; };
    assert.deepEqual(by(0), [200, null]); assert.equal(r[0].len, 11); assert.deepEqual(by(1), [200, null]); assert.equal(r[1].len, 65536); assert.deepEqual(by(2), [200, "too_large"]); assert.deepEqual(by(3), [200, "too_large"]);
    assert.ok(sent.n < 40_000_000, `server was not read to the end of an endless stream (sent ${sent.n})`); assert.deepEqual(by(4), [200, null]); assert.deepEqual(by(5), [200, "too_large"]); assert.deepEqual(by(6), [200, "encoded_response"]); assert.deepEqual(by(7), [302, null]); assert.equal(r[7].len, 0, "redirect body empty and never followed");
    assert.ok((r[8].status === 500 && r[8].reason === "too_large") || (r[8].status === 0 && r[8].reason === "network"), "oversized error body: capped (500/too_large) or, on .NET Framework, aborted fail-closed (0/network) - never read in full. raw: " + JSON.stringify(r[8])); assert.equal(by(9)[1], "deadline"); assert.ok(r[9].ms < 20_000, "deadline respected: " + r[9].ms); assert.deepEqual(by(10), [200, "bad_encoding"]); assert.deepEqual(by(11), [404, null]);
  } finally { s.closeAllConnections?.(); s.close(); }
});

T("S5-H8 error bodies by size: up to the cap the status and text are delivered; above it the result is capped or fail-closed (evidence per size is in the assertion message)", async () => {
  const s = await server(), base = "http://127.0.0.1:" + s.address().port, sizes = [100, 65536, 65537, 70000, 150000, 400000];
  try {
    const r = (await driveAsync({ op: "http", cases: sizes.map((n) => ({ url: base + "/errn/" + n, body: "{}", cap: 65536, deadlineMs: 60000 })) })).results, ev = r.map((x, i) => sizes[i] + ":" + x.status + "/" + x.reason).join(" ");
    for (const i of [0, 1]) { assert.equal(r[i].status, 500, ev); assert.equal(r[i].reason, null, ev); assert.equal(r[i].len, sizes[i], ev); }
    for (let i = 2; i < sizes.length; i++) assert.ok((r[i].status === 500 && r[i].reason === "too_large") || (r[i].status === 0 && r[i].reason === "network"), ev);
    console.log("# H8 evidence " + ev);
  } finally { s.closeAllConnections?.(); s.close(); }
});

T("S5-H6 request bounds: an over-long request body is refused before any connection; a connection error is reported as 'network' without throwing", async () => {
  const r = (await driveAsync({ op: "http", cases: [{ url: "http://127.0.0.1:9/x", body: "a".repeat(70000), cap: 1000, deadlineMs: 1000 }, { url: "http://127.0.0.1:9/x", body: "{}", cap: 1000, deadlineMs: 1000 }] })).results;
  assert.equal(r[0].reason, "request_too_large"); assert.equal(r[0].status, 0); assert.equal(r[1].reason, "network");
});

test("S5-H7 static: every platform call goes through Send-VdHttp with a cap; the download uses the 2 MiB-derived cap; no Invoke-WebRequest to the platform; no plain token parameter; self-test never clears the update marker", () => {
  const a = fs.readFileSync(path.join(ROOT, "agent/device/VeloDesk-DeviceAgent.ps1"), "utf8"), main = a.slice(a.indexOf("function Send-VdHttp"));
  assert.ok(!/Invoke-WebRequest[^\n]*platformUrl/.test(a), "no unbounded platform request"); assert.match(a, /\$MaxApiBytes=65536; \$MaxDownloadBytes=2900000/); assert.ok(2900000 > Math.ceil(2097152 / 3) * 4 + 1024, "cap covers base64(2 MiB)+envelope"); assert.match(a, /update\/download' @\{[^\n]*\} \$MaxDownloadBytes/);
  assert.ok(!/\[string\]\$EnrollmentToken/.test(a.slice(0, a.indexOf("function ")).replace(/<#[\s\S]*?#>/, "")), "no token parameter"); assert.match(a, /Get-VdEnrollmentToken \$StateDir ''/);
  const st = main.slice(main.indexOf("'self-test'{"), main.indexOf("'enroll'{")); assert.ok(!/update-pending-health/.test(st.replace(/#.*$/gm, "")), "self-test must not clear the marker");
  assert.match(a, /AutomaticDecompression=\[System\.Net\.DecompressionMethods\]::None/); assert.match(a, /AllowAutoRedirect=\$false/);
});
