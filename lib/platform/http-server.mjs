/* Node http adapter for the pure handlers in lib/platform (device-http, auth-http, desk-http, ...). It adds NO business logic: it caps the request body (per route with routes[].maxBody), parses the URL, picks the handler by path
   prefix and writes the handler's {status,headers,body}. Fail closed: it refuses to listen on a non-loopback address without TLS options; unknown prefixes get 404; oversize bodies 413;
   a handler that throws gives 500 with no detail. GET /healthz answers {ok:true} only. */
import http from "node:http";
import https from "node:https";
const LOOPBACK = new Set(["127.0.0.1", "::1", "localhost"]);
const readBody = (q, cap) => new Promise((res, rej) => { let n = 0; const c = []; q.on("data", (b) => { n += b.length; if (n > cap) { rej(Object.assign(new Error("too_big"), { code: "too_big" })); q.destroy(); } else c.push(b); }); q.on("end", () => res(Buffer.concat(c).toString("utf8"))); q.on("error", rej); });
export function createHttpServer({ routes = [], host = "127.0.0.1", tls = null, maxBody = 1_048_576 } = {}) {
  if (!LOOPBACK.has(host) && !tls) throw new Error("refused: a non-loopback host requires TLS options");
  if (!Array.isArray(routes) || routes.some((r) => !r || typeof r.prefix !== "string" || !r.prefix.startsWith("/") || typeof r.handler !== "function")) throw new Error("routes: [{prefix, handler}] required");
  const sorted = [...routes].sort((a, b) => b.prefix.length - a.prefix.length);
  const listener = async (q, a) => {
    const send = (r) => { a.writeHead(r.status, r.headers || { "content-type": "application/json" }); a.end(r.body || ""); };
    const url = new URL(q.url || "/", "http://x"), p = url.pathname;
    if (p === "/healthz" && q.method === "GET") return send({ status: 200, headers: { "content-type": "application/json", "cache-control": "no-store" }, body: "{\"ok\":true}" });
    const r = sorted.find((x) => p === x.prefix || p.startsWith(x.prefix.endsWith("/") ? x.prefix : x.prefix + "/"));
    if (!r) return send({ status: 404, body: "{\"error\":\"not_found\"}" });
    let body = ""; if (q.method !== "GET" && q.method !== "HEAD") { try { body = await readBody(q, Number.isInteger(r.maxBody) ? r.maxBody : maxBody); } catch (e) { return send({ status: e.code === "too_big" ? 413 : 400, body: "{\"error\":\"bad_request\"}" }); } }
    try { send(await r.handler({ method: q.method, path: p, query: Object.fromEntries(url.searchParams), headers: q.headers, body, ip: q.socket.remoteAddress || "" })); }
    catch { send({ status: 500, body: "{\"error\":\"internal_error\"}" }); }
  };
  const server = tls ? https.createServer(tls, listener) : http.createServer(listener);
  return {
    server,
    listen: (port = 0) => new Promise((res, rej) => { server.once("error", rej); server.listen(port, host, () => res(server.address())); }),
    close: () => new Promise((res) => { server.close(() => res()); server.closeAllConnections?.(); }),
  };
}
