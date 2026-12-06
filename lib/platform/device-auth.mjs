/* S5: authentication of every Agent -> platform request. The device signs (method, path, timestamp, one-time nonce, SHA-256 of the body) with its enrolled private key
   (non-exportable CNG key on Windows). The platform checks: shape, clock skew, device ACTIVE now (revocation is effective on the next call), signature with THAT device's key,
   and only then burns the nonce (so an outsider cannot burn a victim's nonces with junk). A captured request cannot be replayed (nonce) or moved to another path/body (signed).
   It proves "an enrolled, active device sent exactly this"; it does not prove the device is uncompromised. */
import crypto from "node:crypto";
import { verifyBytes } from "../integrity/manifest.mjs";
const DEV = /^dv_[0-9a-f]{32}$/, NONCE = /^[A-Za-z0-9_-]{22,64}$/, SIG = /^[A-Za-z0-9_-]{80,100}$/;
export const MAX_BODY = 64 * 1024, SKEW_MS = 120_000;
export const requestString = ({ method, path, ts, nonce, body }) => ["VD1", method, path, String(ts), nonce, crypto.createHash("sha256").update(body, "utf8").digest("hex")].join("\n");
export function createDeviceAuth({ store, devices, now = () => Date.now(), skewMs = SKEW_MS } = {}) {
  if (!store || !devices) throw new Error("store and devices required");
  const no = (reason) => ({ ok: false, reason });
  return {
    async verify({ method, path, headers = {}, body = "" }) {
      if (typeof body !== "string" || Buffer.byteLength(body) > MAX_BODY) return no("bad_request");
      const h = (k) => (typeof headers[k] === "string" ? headers[k] : ""), id = h("x-vd-device"), ts = h("x-vd-ts"), nonce = h("x-vd-nonce"), sig = h("x-vd-sig");
      if (!DEV.test(id) || !/^\d{13}$/.test(ts) || !NONCE.test(nonce) || !SIG.test(sig) || typeof method !== "string" || typeof path !== "string" || path.length > 200) return no("unauthenticated");
      if (Math.abs(now() - Number(ts)) > skewMs) return no("unauthenticated"); // one answer for every failure: no oracle
      let d; try { d = await devices.getActive(id); } catch { return no("unavailable"); } if (!d.ok) return no("unauthenticated");
      if (!verifyBytes(requestString({ method, path, ts, nonce, body }), sig, d.device.publicKeyPem)) return no("unauthenticated");
      try { if (!(await store.putIfNew("dnonce/" + id + "/" + crypto.createHash("sha256").update(nonce).digest("hex"), { exp: Number(ts) + 2 * skewMs }))) return no("unauthenticated"); } catch { return no("unavailable"); }
      return { ok: true, device: d.device };
    },
    async purgeNonces() { let n = 0; for (const e of await store.list("dnonce/")) if (e.value && e.value.exp < now() && (await store.deleteIfMatch(e.key, e.etag))) n++; return n; },
  };
}
