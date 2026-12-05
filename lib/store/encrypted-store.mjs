/* S3: encrypting wrapper over a cas-store (same interface). What it does and does NOT do:
   - AES-256-GCM, a FRESH data key per write = HKDF-SHA256(masterKey[kid], salt = 32 random bytes, info = "vd-store/1"), plus a random 96-bit nonce. Because the data key is new every time, a
     nonce collision alone can never produce a (key, nonce) reuse; a per-process guard additionally refuses a repeated (salt, nonce) pair (a broken RNG fails closed instead of silently reusing).
   - AAD = "vd/1|<storage key>|<kid>": a ciphertext moved to another key, or re-labelled with another key id, fails authentication.
   - CAS is unchanged: etags belong to the underlying store and cover the whole envelope; putIfNew/putIfMatch stay single atomic operations of the underlying store.
   - Tamper on get() THROWS integrity_error (callers must treat an exception as "deny"); list() skips undecryptable entries and reports them through onCorrupt (one bad record must not blind the listing).
   NOT covered: key NAMES are plaintext metadata; an attacker who can write storage can restore an OLDER valid ciphertext at the same key (rollback) — AES-GCM cannot detect it without a trusted counter. */
import crypto from "node:crypto";
const VERSION = 1, INFO = Buffer.from("vd-store/1"), b64 = (b) => Buffer.from(b).toString("base64url");
export class IntegrityError extends Error { constructor(reason, key) { super("integrity_error:" + reason); this.code = "integrity_error"; this.reason = reason; this.key = key; } }
export function keyringFromEnv(env) { // VD_STORE_KEYS="k1:<base64 32B>,k2:<...>"  VD_STORE_KEY_CURRENT="k2"
  const ring = {}; for (const part of String(env.VD_STORE_KEYS || "").split(",").filter(Boolean)) { const i = part.indexOf(":"), kid = part.slice(0, i), raw = Buffer.from(part.slice(i + 1), "base64"); if (!/^[A-Za-z0-9_-]{1,32}$/.test(kid) || raw.length !== 32) throw new Error("bad_store_key_entry"); if (ring[kid]) throw new Error("duplicate_key_id"); ring[kid] = raw; }
  const current = env.VD_STORE_KEY_CURRENT; if (!current || !ring[current]) throw new Error("no_current_store_key"); return { keys: ring, current };
}
export function createEncryptedStore({ store, keys, current, onCorrupt = () => {}, randomBytes = crypto.randomBytes, guardSize = 8192 } = {}) {
  if (!store || !keys || !keys[current]) throw new Error("store, keys and a current key id required");
  for (const [kid, k] of Object.entries(keys)) if (!/^[A-Za-z0-9_-]{1,32}$/.test(kid) || !Buffer.isBuffer(k) || k.length !== 32) throw new Error("keys must be 32-byte Buffers");
  const seen = new Set(), order = []; // bounded memory of (salt|nonce) pairs used by THIS process
  const fresh = () => { const salt = randomBytes(32), nonce = randomBytes(12), id = salt.toString("hex") + nonce.toString("hex"); if (salt.length !== 32 || nonce.length !== 12 || seen.has(id)) throw new Error("rng_failure"); seen.add(id); order.push(id); if (order.length > guardSize) seen.delete(order.shift()); return { salt, nonce }; };
  fresh(); fresh(); // self-test at construction: a constant RNG is refused before the first write
  const aad = (key, kid) => Buffer.from(`vd/${VERSION}|${key}|${kid}`);
  const dk = (kid, salt) => Buffer.from(crypto.hkdfSync("sha256", keys[kid], salt, INFO, 32));
  function seal(key, value) {
    const { salt, nonce } = fresh(), c = crypto.createCipheriv("aes-256-gcm", dk(current, salt), nonce); c.setAAD(aad(key, current));
    const ct = Buffer.concat([c.update(Buffer.from(JSON.stringify(value))), c.final()]); return { v: VERSION, kid: current, s: b64(salt), n: b64(nonce), c: b64(ct), t: b64(c.getAuthTag()) };
  }
  function open(key, env) {
    if (!env || env.v !== VERSION || typeof env.kid !== "string" || !keys[env.kid]) throw new IntegrityError(env && env.kid && !keys[env.kid] ? "unknown_key_id" : "bad_envelope", key);
    try { const salt = Buffer.from(env.s, "base64url"), nonce = Buffer.from(env.n, "base64url"), tag = Buffer.from(env.t, "base64url"); if (salt.length !== 32 || nonce.length !== 12 || tag.length !== 16) throw new Error("len");
      const d = crypto.createDecipheriv("aes-256-gcm", dk(env.kid, salt), nonce); d.setAAD(aad(key, env.kid)); d.setAuthTag(tag); return JSON.parse(Buffer.concat([d.update(Buffer.from(env.c, "base64url")), d.final()]).toString());
    } catch (e) { if (e instanceof IntegrityError) throw e; throw new IntegrityError("authentication_failed", key); }
  }
  const self = {
    async get(key) { const e = await store.get(key); return e ? { value: open(key, e.value), etag: e.etag } : null; },
    async putIfNew(key, value) { return store.putIfNew(key, seal(key, value)); },
    async putIfMatch(key, value, etag) { return store.putIfMatch(key, seal(key, value), etag); },
    async deleteIfMatch(key, etag) { return store.deleteIfMatch(key, etag); },
    async list(prefix = "") { const out = []; for (const e of await store.list(prefix)) { try { out.push({ key: e.key, value: open(e.key, e.value), etag: e.etag }); } catch (x) { if (!(x instanceof IntegrityError)) throw x; onCorrupt({ key: e.key, reason: x.reason }); } } return out; },
    /* Re-encrypt one record under the CURRENT key (rotation). CAS: if somebody wrote in between, nothing is overwritten. */
    async rewrap(key) { const e = await store.get(key); if (!e) return { ok: false, reason: "not_found" }; const v = open(key, e.value); if (e.value.kid === current) return { ok: true, changed: false }; return (await store.putIfMatch(key, seal(key, v), e.etag)) ? { ok: true, changed: true } : { ok: false, reason: "contention" }; },
    async rewrapAll(prefix = "") { let changed = 0, failed = 0, contention = 0; for (const e of await store.list(prefix)) { try { const r = await self.rewrap(e.key); if (r.ok && r.changed) changed++; else if (!r.ok) contention++; } catch { failed++; } } return { changed, failed, contention }; },
    currentKeyId: current,
  };
  return self;
}
