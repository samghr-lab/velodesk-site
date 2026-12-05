/* S3: backup/restore of the RAW (still encrypted) records. The bundle is authenticated (HMAC-SHA256 over a digest of all entries, with a backup secret that is NOT a store key), so a
   tampered, truncated or re-ordered bundle is refused before anything is written. Restore never overwrites: it uses putIfNew, reports records that already exist (identical vs conflicting)
   and supports dry-run. A bundle restored into a store does not restore the audit chain's EXTERNAL checkpoints (none exist yet). Restore of a real Blobs store: UNTESTED. */
import crypto from "node:crypto";
import { canonicalJson } from "../integrity/manifest.mjs";
export const BACKUP_SCHEMA = "velodesk-backup/1";
const digestOf = (entries) => crypto.createHash("sha256").update(canonicalJson(entries)).digest("hex");
const macOf = (secret, b) => crypto.createHmac("sha256", secret).update(`${b.schema}|${b.createdAt}|${b.count}|${b.digest}`).digest("hex");
const okSecret = (s) => Buffer.isBuffer(s) && s.length >= 32;
export async function exportBackup({ store, secret, prefix = "", now = () => Date.now() } = {}) {
  if (!store || !okSecret(secret)) throw new Error("store and a >=32-byte backup secret required");
  const entries = (await store.list(prefix)).map((e) => ({ key: e.key, value: e.value })), b = { schema: BACKUP_SCHEMA, createdAt: now(), count: entries.length, digest: digestOf(entries), entries };
  return { ...b, mac: macOf(secret, b) };
}
export function verifyBackup(bundle, secret) {
  if (!okSecret(secret)) return { ok: false, reason: "bad_secret" };
  if (!bundle || bundle.schema !== BACKUP_SCHEMA || !Array.isArray(bundle.entries) || typeof bundle.mac !== "string" || !Number.isInteger(bundle.count) || bundle.count !== bundle.entries.length) return { ok: false, reason: "bad_bundle" };
  if (digestOf(bundle.entries) !== bundle.digest) return { ok: false, reason: "digest_mismatch" };
  const a = Buffer.from(macOf(secret, bundle), "hex"), c = Buffer.from(bundle.mac, "hex"); if (a.length !== c.length || !crypto.timingSafeEqual(a, c)) return { ok: false, reason: "bad_mac" };
  const keys = new Set(); for (const e of bundle.entries) { if (!e || typeof e.key !== "string" || !/^[A-Za-z0-9][A-Za-z0-9_\-./]{0,230}$/.test(e.key) || e.key.includes("..") || keys.has(e.key)) return { ok: false, reason: "bad_entry" }; keys.add(e.key); }
  return { ok: true };
}
export async function restoreBackup(bundle, { store, secret, dryRun = false } = {}) {
  const v = verifyBackup(bundle, secret); if (!v.ok) return v; if (!store) return { ok: false, reason: "no_store" };
  const r = { ok: true, dryRun, written: 0, identical: 0, conflicts: [] };
  for (const e of bundle.entries) { const cur = await store.get(e.key); if (cur) { if (canonicalJson(cur.value) === canonicalJson(e.value)) r.identical++; else r.conflicts.push(e.key); continue; } if (dryRun) { r.written++; continue; } if (await store.putIfNew(e.key, e.value)) r.written++; else r.conflicts.push(e.key); }
  r.ok = r.conflicts.length === 0; if (!r.ok) r.reason = "conflicts"; return r;
}
