/* LOCAL DEVELOPMENT SERVER (not a deployment). Starts the internal desk API on loopback with a local file store.
     VD_DEV_TOKEN   required: the bearer secret of this dev session (nothing is hard-coded; never use a production value)
     VD_DEV_TENANT  tenant id of the dev company (default dev-company)
     VD_DATA_DIR    data directory (default ./.dev-data, git-ignored)    PORT (default 8787)
   Dev identity: the bearer token maps to the actor named in the x-vd-actor header (employee | l2_engineer | it_approver | system) and the person in x-vd-person. This is a DEV convenience for tests
   and local work only: it exists because the real login (OIDC) and device wiring need production configuration owned by the owner. The device and auth APIs are NOT mounted here. */
import crypto from "node:crypto";
import { createFileStore } from "../store/file-store.mjs";
import { createNativeDesk } from "./native-desk.mjs";
import { createDeskApi } from "./desk-http.mjs";
import { createHttpServer } from "./http-server.mjs";
import { ACTORS } from "../business/l1l2.mjs";
import { serverConfigFromEnv } from "./compose.mjs";

export function buildDevServer({ token, tenantId = "dev-company", dataDir = "./.dev-data", host = "127.0.0.1" } = {}) {
  if (typeof token !== "string" || token.length < 16) throw new Error("refused: VD_DEV_TOKEN (>= 16 chars) is required");
  const store = createFileStore(dataDir), desks = new Map();
  const deskFor = (t) => { if (t !== tenantId) throw new Error("forbidden"); if (!desks.has(t)) desks.set(t, createNativeDesk({ store, tenantId: t })); return desks.get(t); };
  const eq = (a, b) => { const x = crypto.createHash("sha256").update(String(a)).digest(), y = crypto.createHash("sha256").update(String(b)).digest(); return crypto.timingSafeEqual(x, y); };
  const authorize = async (req) => {
    const h = Object.fromEntries(Object.entries(req.headers || {}).map(([k, v]) => [k.toLowerCase(), String(v)])), m = /^Bearer (.+)$/.exec(h.authorization || "");
    if (!m || !eq(m[1], token)) return { ok: false };
    const actor = h["x-vd-actor"]; if (!ACTORS.includes(actor)) return { ok: false };
    return { ok: true, tenantId, actor, personId: h["x-vd-person"] || undefined };
  };
  const http = createHttpServer({ host, routes: [{ prefix: "/api/desk", handler: createDeskApi({ deskFor, authorize }) }] });
  return { ...http, store, async close() { await http.close(); await store.close(); } };
}
if (import.meta.url === new URL(process.argv[1] ? "file://" + process.argv[1] : "x:").href) {
  try {
    const cfg = serverConfigFromEnv();
    const s = buildDevServer({ token: process.env.VD_DEV_TOKEN, tenantId: process.env.VD_DEV_TENANT || "dev-company", dataDir: process.env.VD_DATA_DIR || "./.dev-data", host: cfg.host });
    const a = await s.listen(cfg.port); console.log("dev desk server on http://127.0.0.1:" + a.port + " (file store, dev token; HOST/PORT from the environment, default loopback)");
    for (const sig of ["SIGINT", "SIGTERM"]) process.on(sig, async () => { await s.close(); process.exit(0); });
  } catch (e) { console.error(String(e.message || e)); process.exit(2); }
}
