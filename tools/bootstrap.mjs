/* First-run command: node tools/bootstrap.mjs --new-keys   prints a fresh VD_STORE_KEYS set (nothing is stored)
                      node tools/bootstrap.mjs --login <name> [--name "Display name"]   creates the owner once, prints a one-time activation code (open /app/login and use it)
   Refused when an owner already exists. Run it with the server stopped (the file store has one process lock). There is deliberately no HTTP route for this. */
import crypto from "node:crypto";
import { openStores, bootstrapOwner } from "../lib/platform/app.mjs";
const arg = (n) => { const i = process.argv.indexOf(n); return i > 0 ? process.argv[i + 1] : undefined; };
if (process.argv.includes("--new-keys")) {
  console.log("VD_STORE_KEYS=k1:" + crypto.randomBytes(32).toString("base64") + "\nVD_STORE_KEY_CURRENT=k1\n# keep these outside the repository; losing them makes the data unreadable");
} else {
  const login = arg("--login"); if (!login) { console.error("usage: --new-keys | --login <name> [--name <display name>]"); process.exit(1); }
  let s; try { s = openStores({ dataDir: process.env.VD_DATA_DIR || "./.app-data" }); } catch (e) { console.error(String(e.message)); process.exit(2); }
  try {
    const r = await bootstrapOwner({ store: s.store, login, name: arg("--name") || "Owner" });
    if (!r.ok) { console.error("refused: " + r.reason); process.exitCode = 3; }
    else console.log("owner created: " + r.login + " (" + r.ownerPersonId + ")\nactivation code (shown once, valid 72 h): " + r.activationCode + "\nNext: npm start, open /app/login, 'Activate a new account'.");
  } finally { await s.file.close(); }
}
