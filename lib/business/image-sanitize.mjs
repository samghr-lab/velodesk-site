/* Removes metadata (EXIF, XMP, IPTC, comments, appended bytes) from a screenshot BEFORE it may leave for an AI provider. Pure, in memory, nothing is stored.
   Accepts JPEG, PNG and WebP only; anything else or anything malformed is refused (fail closed). It does NOT look at pixels: text visible IN the picture is not removed. */
export const MAX_IMAGE_BYTES = 5 * 1024 * 1024;
const PNG_SIG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const PNG_KEEP = new Set(["IHDR", "PLTE", "IDAT", "IEND", "tRNS", "gAMA", "cHRM", "sRGB", "iCCP", "pHYs"]);
const bad = (reason) => ({ ok: false, reason });

function jpeg(b) {
  const out = [b.subarray(0, 2)]; let i = 2;
  while (i + 1 < b.length) {
    if (b[i] !== 0xff) return null;
    const m = b[i + 1];
    if (m === 0xff) { i++; continue; }
    if (m === 0xd9) { out.push(b.subarray(i, i + 2)); return Buffer.concat(out); } // EOI: anything after it is dropped
    if (i + 4 > b.length) return null;
    const len = b.readUInt16BE(i + 2); if (len < 2 || i + 2 + len > b.length) return null;
    let end = i + 2 + len;
    if (m === 0xda) { while (end + 1 < b.length && !(b[end] === 0xff && b[end + 1] !== 0x00 && b[end + 1] !== 0xff && !(b[end + 1] >= 0xd0 && b[end + 1] <= 0xd7))) end++; if (end + 1 >= b.length) return null; }
    const metadata = m === 0xfe || (m >= 0xe1 && m <= 0xef && m !== 0xee); // COM, APP1..APP15 except Adobe APP14 (colour transform)
    if (!metadata) out.push(b.subarray(i, end));
    i = end;
  }
  return null;
}
function png(b) {
  const out = [b.subarray(0, 8)]; let i = 8;
  while (i + 12 <= b.length) {
    const len = b.readUInt32BE(i), type = b.toString("latin1", i + 4, i + 8), end = i + 12 + len; if (end > b.length) return null;
    if (PNG_KEEP.has(type)) out.push(b.subarray(i, end));
    if (type === "IEND") return Buffer.concat(out);
    i = end;
  }
  return null;
}
function webp(b) {
  const out = []; let i = 12; const total = b.readUInt32LE(4) + 8; if (total > b.length) return null;
  while (i + 8 <= total) {
    const type = b.toString("latin1", i, i + 4), len = b.readUInt32LE(i + 4), end = i + 8 + len + (len & 1); if (i + 8 + len > total) return null;
    if (type !== "EXIF" && type !== "XMP ") { const c = Buffer.from(b.subarray(i, Math.min(end, total))); if (type === "VP8X" && c.length > 8) c[8] &= ~0x0c; out.push(c); }
    i = end;
  }
  const body = Buffer.concat(out), head = Buffer.alloc(12); head.write("RIFF", 0, "latin1"); head.writeUInt32LE(body.length + 4, 4); head.write("WEBP", 8, "latin1");
  return Buffer.concat([head, body]);
}
export function sanitizeImage(input) {
  try {
    if (!(input instanceof Uint8Array)) return bad("not_bytes");
    if (input.length > MAX_IMAGE_BYTES) return bad("too_large");
    const b = Buffer.from(input);
    let bytes = null, mime = null;
    if (b.length > 4 && b[0] === 0xff && b[1] === 0xd8) { mime = "image/jpeg"; bytes = jpeg(b); }
    else if (b.length > 20 && b.subarray(0, 8).equals(PNG_SIG)) { mime = "image/png"; bytes = png(b); }
    else if (b.length > 20 && b.toString("latin1", 0, 4) === "RIFF" && b.toString("latin1", 8, 12) === "WEBP") { mime = "image/webp"; bytes = webp(b); }
    else return bad("unsupported_type");
    return bytes ? { ok: true, bytes, mime } : bad("malformed");
  } catch { return bad("malformed"); }
}
