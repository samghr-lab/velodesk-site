// Test-only local proxy for the Phase 3 proxy validation. Modes: forward (a working proxy), block (403 for everything, CONNECT refused), captive (plain HTTP answered with a login page, CONNECT tunnelled).
import http from "node:http";
import net from "node:net";
const [mode, portArg] = process.argv.slice(2);
const port = Number(portArg);
if (!["forward", "block", "captive"].includes(mode) || !port) { console.error("usage: proxy-sim.mjs forward|block|captive PORT"); process.exit(2); }
const log = (...a) => console.log(new Date().toISOString(), mode, ...a);
const srv = http.createServer((req, res) => {
  log("HTTP", req.method, req.url);
  if (mode === "block") { res.writeHead(403, { "content-type": "text/plain" }); return res.end("blocked by proxy policy"); }
  if (mode === "captive") { res.writeHead(200, { "content-type": "text/html" }); return res.end("<html><body>Sign in to the corporate network</body></html>"); }
  const u = new URL(req.url);
  const up = http.request({ host: u.hostname, port: u.port || 80, path: u.pathname + u.search, method: req.method, headers: req.headers }, (r) => { res.writeHead(r.statusCode, r.headers); r.pipe(res); });
  up.on("error", () => { res.writeHead(502); res.end(); }); req.pipe(up);
});
srv.on("connect", (req, sock, head) => {
  log("CONNECT", req.url);
  if (mode === "block") { sock.end("HTTP/1.1 403 Forbidden\r\n\r\n"); return; }
  const [h, p] = req.url.split(":"); const up = net.connect(Number(p) || 443, h, () => { sock.write("HTTP/1.1 200 Connection Established\r\n\r\n"); up.write(head); up.pipe(sock); sock.pipe(up); });
  up.on("error", () => sock.destroy()); sock.on("error", () => up.destroy());
});
srv.listen(port, "127.0.0.1", () => log("listening", port));
