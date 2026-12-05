/* S3: backup/restore of the RAW (still encrypted) records. The bundle is authenticated (HMAC-SHA256 over a digest of all entries, with a backup secret that is NOT a store key), so a
   tampered, truncated or re-ordered bundle is refused before anything is written. Restore never overwrites: it uses putIfNew, reports records that already exist (identical vs conflicting)
   and supports dry-run. A bundle restored into a store does not restore the audit chain's EXTERNAL checkpoints (none exist yet). Restore of a real Blobs store: UNTESTED. */
import crypto from "node:crypto";
import { canonicalJson } from "../integrity/manifest.mjs";
export const BACKUP_SCHEMA = "velodesk-backup/2";
export const BACKUP_MIN_DAYS = 7, BACKUP_MAX_DAYS = 90, BACKUP_DEFAULT_DAYS = 35, DAY = 86_400_000;
const digestOf = (entries) => crypto.createHash("sha256").update(canonicalJson(entries)).digest("hex");
const macOf = (secret, b) => crypto.createHmac("sha256", secret).update(`${b.schema}|${b.createdAt}|${b.expiresAt}|${b.count}|${b.digest}|${crypto.createHash("sha256").update(canonicalJson(b.tombstones || [])).digest("hex")}`).digest("hex");
const okSecret = (s) => Buffer.isBuffer(s) && s.length >= 32;
/* Every backup EXPIRES (retentionDays, system bounds 7..90, default 35) and carries the deletion ledger (hashes of keys erased so far) so a restore cannot resurrect them. */
export async function exportBackup({ store, secret, prefix = "", now = () => Date.now(), retentionDays = BACKUP_DEFAULT_DAYS, ledger = [] } = {}) {
  if (!store || !okSecret(secret)) throw new Error("store and a >=32-byte backup secret required");
  if (!Number.isInteger(retentionDays) || retentionDays < BACKUP_MIN_DAYS || retentionDays > BACKUP_MAX_DAYS) throw new Error("retention_out_of_system_limits");
  const entries = (await store.list(prefix)).map((e) => ({ key: e.key, value: e.value })), t = now(), b = { schema: BACKUP_SCHEMA, createdAt: t, expiresAt: t + retentionDays * DAY, count: entries.length, digest: digestOf(entries), tombstones: [...new Set(ledger)].sort(), entries };
  return { ...b, mac: macOf(secret, b) };
}
export function verifyBackup(bundle, secret, { now = () => Date.now() } = {}) {
  if (!okSecret(secret)) return { ok: false, reason: "bad_secret" };
  if (!bundle || bundle.schema !== BACKUP_SCHEMA || !Array.isArray(bundle.entries) || typeof bundle.mac !== "string" || !Number.isFinite(bundle.createdAt) || !Number.isFinite(bundle.expiresAt) || !Array.isArray(bundle.tombstones) || !Number.isInteger(bundle.count) || bundle.count !== bundle.entries.length) return { ok: false, reason: "bad_bundle" };
  if (digestOf(bundle.entries) !== bundle.digest) return { ok: false, reason: "digest_mismatch" };
  const a = Buffer.from(macOf(secret, bundle), "hex"), c = Buffer.from(bundle.mac, "hex"); if (a.length !== c.length || !crypto.timingSafeEqual(a, c)) return { ok: false, reason: "bad_mac" };
  if (bundle.expiresAt - bundle.createdAt > BACKUP_MAX_DAYS * DAY || bundle.expiresAt <= bundle.createdAt) return { ok: false, reason: "bad_expiry" };
  if (bundle.createdAt > now() + 5 * 60_000) return { ok: false, reason: "from_the_future" };
  if (now() >= bundle.expiresAt) return { ok: false, reason: "backup_expired" };
  const keys = new Set(); for (const e of bundle.entries) { if (!e || typeof e.key !== "string" || !/^[A-Za-z0-9][A-Za-z0-9_\-./]{0,230}$/.test(e.key) || e.key.includes("..") || keys.has(e.key)) return { ok: false, reason: "bad_entry" }; keys.add(e.key); }
  return { ok: true };
}
/* ledger: hashes of keys that were deleted on purpose (the live deletion ledger and/or an external copy). Those entries are NOT written back (counted as `suppressed`). */
export async function restoreBackup(bundle, { store, secret, dryRun = false, now = () => Date.now(), ledger = [] } = {}) {
  const v = verifyBackup(bundle, secret, { now }); if (!v.ok) return v; if (!store) return { ok: false, reason: "no_store" };
  const dead = new Set([...(bundle.tombstones || []), ...ledger]), r = { ok: true, dryRun, written: 0, identical: 0, suppressed: 0, conflicts: [] };
  for (const e of bundle.entries) { if (!e.key.startsWith("tomb/") && dead.has(crypto.createHash("sha256").update(e.key).digest("hex"))) { r.suppressed++; continue; } const cur = await store.get(e.key); if (cur) { if (canonicalJson(cur.value) === canonicalJson(e.value)) r.identical++; else r.conflicts.push(e.key); continue; } if (dryRun) { r.written++; continue; } if (await store.putIfNew(e.key, e.value)) r.written++; else r.conflicts.push(e.key); }
  r.ok = r.conflicts.length === 0; if (!r.ok) r.reason = "conflicts"; return r;
}
