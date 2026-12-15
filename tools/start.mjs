/* npm start: the whole platform on one server (lib/platform/app.mjs). The trees, the engine and the rule router are injected HERE because lib never imports scenario-gym.
   Environment: PORT, HOST (default 127.0.0.1), VD_DATA_DIR, VD_STORE_KEYS + VD_STORE_KEY_CURRENT (required), VD_PLATFORM_OWNERS (optional), VD_ORIGIN, VD_ENV=production (needs VD_TLS_CERT/VD_TLS_KEY and an https VD_ORIGIN),
   VD_SESSION_SECRET (optional), VD_OWNER_KEY_FILE (optional). First run: node tools/bootstrap.mjs --login <name>. Not a deployment. */
import { fileURLToPath } from "node:url";
import { buildApp } from "../lib/platform/app.mjs";
import { decide } from "../scenario-gym/lib/engine.mjs";
import { TREES } from "../scenario-gym/trees/index.mjs";
import { VERIFY } from "../scenario-gym/verification-map.mjs";
import { route } from "../scenario-gym/lib/router.mjs";

export const publicDir = fileURLToPath(new URL("../public/app/", import.meta.url));
export const injected = { trees: TREES, decide, verifyMap: VERIFY, routeText: route, publicDir };
if (process.argv[1] && import.meta.url === new URL("file://" + process.argv[1]).href) {
  try {
    const app = await buildApp({ ...injected });
    const a = await app.listen();
    console.log("VeloDesk on port " + a.port + (app.simulation ? " — SIMULATION mode (not signed for Windows)" : "") + ". Pages: /app/login");
    for (const sig of ["SIGINT", "SIGTERM"]) process.on(sig, async () => { await app.close(); process.exit(0); });
  } catch (e) { console.error(String(e.message || e)); process.exit(2); }
}
