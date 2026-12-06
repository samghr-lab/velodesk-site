/* S5: keyStorage is self-declared. A device that claims "tpm" gets NO extra trust: records say it is unattested, and no code path decides on it. */
import test from "node:test"; import assert from "node:assert/strict"; import fs from "node:fs"; import path from "node:path";
import { world } from "./helpers/attack-world.mjs"; import { newDeviceKey } from "../lib/integrity/signed-result.mjs"; import { fileURLToPath } from "node:url";
const LIB = path.join(path.dirname(path.dirname(fileURLToPath(import.meta.url))), "lib");
test("S5-K1 enrolled records mark keyStorage as unattested, for 'tpm' and 'software' alike", async () => {
  const w = await world();
  for (const ks of ["tpm", "software"]) { const h = "pc-" + ks; await w.devices.addAllowList({ tenantId: "acme-corp", hostnames: [h], actor: "admin:x" }); const tok = (await w.devices.issueEnrollmentToken({ tenantId: "acme-corp", deviceClass: "managed", actor: "admin:x" })).token;
    const e = await w.devices.enroll({ token: tok, publicKeyPem: newDeviceKey().publicKeyPem, keyStorage: ks, hostname: h }); assert.equal(e.ok, true); const d = (await w.devices.getActive(e.deviceId)).device; assert.equal(d.keyStorage, ks); assert.equal(d.keyStorageAttested, false, ks); }
});
test("S5-K2 no decision in lib/ reads keyStorage (only the identity registry stores and reports it)", () => {
  const hits = []; const walk = (d) => { for (const n of fs.readdirSync(d, { withFileTypes: true })) { const f = path.join(d, n.name); if (n.isDirectory()) walk(f); else if (/\.mjs$/.test(n.name) && /keyStorage/.test(fs.readFileSync(f, "utf8"))) hits.push(path.relative(LIB, f)); } }; walk(LIB);
  assert.deepEqual(hits.sort(), ["identity/device.mjs", "platform/device-http.mjs"], "any new use of keyStorage must be reviewed: it is a claim, not evidence");
  const src = fs.readFileSync(path.join(LIB, "identity/device.mjs"), "utf8"); assert.ok(!/keyStorage\s*(===|!==|==)/.test(src.replace(/KEY_STORAGE\.includes\(keyStorage\)/g, "")), "never compared in a decision");
});
