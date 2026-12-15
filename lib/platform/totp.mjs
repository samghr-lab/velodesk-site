/* TOTP (RFC 6238: HMAC-SHA1, 6 digits, 30 s). Pure. verifyTotp returns the matched time step so the caller can refuse to accept the same step twice. */
import crypto from "node:crypto";
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
export function base32(buf) { let bits = 0, v = 0, out = ""; for (const b of buf) { v = ((v << 8) | b) & 0xfffff; bits += 8; while (bits >= 5) { out += B32[(v >>> (bits - 5)) & 31]; bits -= 5; } } return bits ? out + B32[(v << (5 - bits)) & 31] : out; }
export function unbase32(s) { let bits = 0, v = 0; const out = []; for (const c of String(s).toUpperCase().replace(/[\s=]/g, "")) { const i = B32.indexOf(c); if (i < 0) throw new Error("bad_base32"); v = ((v << 5) | i) & 0xfffff; bits += 5; if (bits >= 8) { out.push((v >>> (bits - 8)) & 255); bits -= 8; } } return Buffer.from(out); }
export function totpAt(secret, step) {
  const msg = Buffer.alloc(8); msg.writeBigUInt64BE(BigInt(step));
  const h = crypto.createHmac("sha1", unbase32(secret)).update(msg).digest(), o = h[h.length - 1] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}
export const stepOf = (ms) => Math.floor(ms / 30_000);
export function verifyTotp(secret, code, nowMs, { window = 1, after = -1 } = {}) {
  if (typeof code !== "string" || !/^[0-9]{6}$/.test(code)) return null;
  let hit = null; const cur = stepOf(nowMs);
  for (let d = -window; d <= window; d++) { const s = cur + d; if (crypto.timingSafeEqual(Buffer.from(totpAt(secret, s)), Buffer.from(code)) && s > after) hit = s; }
  return hit;
}
