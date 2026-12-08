/* Generates THROWAWAY TEST material for the Windows 11 VM test plan (never production): two P-256 test keys, a valid agent.json, a deliberately invalid one,
   and the SHA-256 values the installer needs. The private keys are written next to the output with a TEST-ONLY name: delete the folder after the test.
   usage: node tools/win-vm-test/make-test-config.mjs <outDir> [platformUrl] */
import fs from "node:fs"; import path from "node:path"; import crypto from "node:crypto"; import { fileURLToPath } from "node:url";
import { newDeviceKey } from "../../lib/integrity/signed-result.mjs";
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../.."), out = path.resolve(process.argv[2] || ""), url = process.argv[3] || "https://platform.invalid", tenant = process.argv[4] || "testco-vm";
if (!process.argv[2]) { console.error("usage: node tools/win-vm-test/make-test-config.mjs <outDir> [platformUrl] [tenantId]"); process.exit(2); }
if (!/^https:\/\/[A-Za-z0-9.-]+(:\d+)?$/.test(url)) { console.error("platformUrl must be https://host[:port]"); process.exit(2); }
fs.mkdirSync(out, { recursive: true }); const ex = newDeviceKey(), rl = newDeviceKey(), sha = (b) => crypto.createHash("sha256").update(b).digest("hex");
const cfg = { platformUrl: url, tenantId: tenant, deviceId: "dv_" + crypto.randomBytes(16).toString("hex"), execKeys: { x1: ex.publicKeyPem }, releaseKeys: { r1: rl.publicKeyPem }, version: 1 };
const bad = { ...cfg, execKeys: { x1: "not-a-key" } }, w = (n, o) => { const f = path.join(out, n), b = Buffer.from(typeof o === "string" ? o : JSON.stringify(o, null, 1)); fs.writeFileSync(f, b); return { f, h: sha(b) }; };
const good = w("agent.json", cfg), badc = w("agent-bad.json", bad), agent = path.join(ROOT, "agent/device/VeloDesk-DeviceAgent.ps1");
w("TEST-ONLY-private-keys.json", { WARNING: "throwaway TEST keys, delete after the test", exec: ex.privateKeyPem, release: rl.privateKeyPem });
const inputs = { repoRoot: ROOT, agentPath: agent, agentSha256: sha(fs.readFileSync(agent)), configPath: good.f, configSha256: good.h, badConfigPath: badc.f, badConfigSha256: badc.h, deviceId: cfg.deviceId, note: "TEST material only" };
w("inputs.json", inputs); console.log(JSON.stringify(inputs, null, 1));
