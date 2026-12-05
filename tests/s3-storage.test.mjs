/* S3: encrypted store, CAS integrity under concurrency, nonce/key uniqueness, rotation, backup/restore. Evidence: [simulated] on the in-memory store. Netlify Blobs behaviour is UNVERIFIED. */
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createMemoryStore } from "../lib/store/cas-store.mjs";
import { createEncryptedStore, keyringFromEnv, IntegrityError } from "../lib/store/encrypted-store.mjs";
import { exportBackup, restoreBackup, verifyBackup } from "../lib/store/backup.mjs";

const K = () => crypto.randomBytes(32), mk = (over = {}) => { const base = createMemoryStore(), keys = { k1: K() }, enc = createEncryptedStore({ store: base, keys, current: "k1", ...over }); return { base, keys, enc }; };
const jitter = (store) => { const d = () => new Promise((r) => setTimeout(r, Math.floor(Math.random() * 3))); return { get: async (k) => { await d(); return store.get(k); }, putIfNew: async (k, v) => { await d(); return store.putIfNew(k, v); }, putIfMatch: async (k, v, e) => { await d(); return store.putIfMatch(k, v, e); }, list: async (p) => { await d(); return store.list(p); } }; };

test("S3-01 round trip; plaintext never reaches the underlying store; same value encrypts differently each time", async () => {
  const { base, enc } = mk(); const secret = { name: "Samer", pin: "SECRET-VALUE-123" }; assert.equal(await enc.putIfNew("person/a", secret), true);
  assert.deepEqual((await enc.get("person/a")).value, secret); assert.equal(await enc.get("person/none"), null);
  const raw = JSON.stringify((await base.get("person/a")).value); assert.ok(!raw.includes("SECRET-VALUE-123") && !raw.includes("Samer"));
  await enc.putIfNew("person/b", secret); const a = (await base.get("person/a")).value, b = (await base.get("person/b")).value; assert.notEqual(a.c, b.c); assert.notEqual(a.n, b.n); assert.notEqual(a.s, b.s);
});
test("S3-02 tamper: any flipped field, a swapped ciphertext (other key), an unknown key id, a wrong master key -> integrity_error, never garbage or null", async () => {
  const { base, enc, keys } = mk(); await enc.putIfNew("a", { v: 1 }); await enc.putIfNew("b", { v: 2 }); const raw = (await base.get("a")).value;
  const put = async (key, value) => { const e = await base.get(key); assert.equal(await base.putIfMatch(key, value, e.etag), true); };
  for (const f of ["c", "t", "n", "s"]) { const bad = { ...raw, [f]: Buffer.from(raw[f], "base64url").map((x, i) => (i === 0 ? x ^ 1 : x)).toString("base64url") }; await put("a", bad); await assert.rejects(() => enc.get("a"), (e) => e instanceof IntegrityError, f); }
  await put("a", { ...raw, kid: "k1x" }); await assert.rejects(() => enc.get("a"), /unknown_key_id/); await put("a", { ...raw, v: 2 }); await assert.rejects(() => enc.get("a"), /bad_envelope/); await put("a", "plain"); await assert.rejects(() => enc.get("a"), /bad_envelope/);
  await put("a", (await base.get("b")).value); await assert.rejects(() => enc.get("a"), /authentication_failed/, "ciphertext of key b moved to key a is refused (AAD binds the key name)");
  await put("a", raw); assert.deepEqual((await enc.get("a")).value, { v: 1 }, "non-vacuity: the untouched envelope still opens");
  const other = createEncryptedStore({ store: base, keys: { k1: K() }, current: "k1" }); await assert.rejects(() => other.get("a"), /authentication_failed/, "wrong master key");
  assert.ok(keys.k1);
});
test("S3-03 list() skips and REPORTS corrupt records instead of failing or returning them", async () => {
  const bad = []; const { base, enc } = mk({ onCorrupt: (x) => bad.push(x) }); await enc.putIfNew("p/1", { v: 1 }); await enc.putIfNew("p/2", { v: 2 }); const e = await base.get("p/2"); await base.putIfMatch("p/2", { ...e.value, c: "AAAA" }, e.etag);
  assert.deepEqual((await enc.list("p/")).map((x) => x.key), ["p/1"]); assert.deepEqual(bad, [{ key: "p/2", reason: "authentication_failed" }]);
});
test("S3-04 CAS through encryption: 40 parallel putIfNew on one key -> exactly one winner; stale etag refused; 40 parallel putIfMatch with the SAME etag -> exactly one winner", async () => {
  const { base, keys } = mk(); const enc = createEncryptedStore({ store: jitter(base), keys, current: "k1" });
  const n = await Promise.all(Array.from({ length: 40 }, (_, i) => enc.putIfNew("k", { i }))); assert.equal(n.filter(Boolean).length, 1); const w = (await enc.get("k")).value.i; assert.equal(n.findIndex(Boolean), w, "the stored value is the winner's");
  const e = await enc.get("k"); const m = await Promise.all(Array.from({ length: 40 }, (_, i) => enc.putIfMatch("k", { i: 100 + i }, e.etag))); assert.equal(m.filter(Boolean).length, 1);
  assert.equal(await enc.putIfMatch("k", { i: -1 }, e.etag), false, "the old etag is dead"); assert.equal(await enc.putIfMatch("k", { i: -1 }, ""), false); assert.equal(await enc.putIfMatch("missing", { i: 1 }, "e1"), false);
});
test("S3-05 no lost update: 12 workers x 10 CAS read-modify-write increments of one counter end at exactly 120", async () => {
  const { base, keys } = mk(); const enc = createEncryptedStore({ store: jitter(base), keys, current: "k1" }); await enc.putIfNew("ctr", { n: 0 });
  const bump = async () => { for (let t = 0; t < 500; t++) { const e = await enc.get("ctr"); if (await enc.putIfMatch("ctr", { n: e.value.n + 1 }, e.etag)) return true; } return false; };
  const res = await Promise.all(Array.from({ length: 12 }, async () => { let ok = 0; for (let i = 0; i < 10; i++) if (await bump()) ok++; return ok; })); assert.equal(res.reduce((a, b) => a + b, 0), 120); assert.equal((await enc.get("ctr")).value.n, 120);
});
test("S3-06 nonce/key uniqueness: 20000 writes produce 20000 distinct (salt, nonce) pairs and distinct derived data keys; a constant or repeating RNG fails closed", async () => {
  const { base, enc } = mk(); const seen = new Set(); for (let i = 0; i < 20000; i++) { await enc.putIfNew("k" + i, { i }); const r = (await base.get("k" + i)).value; seen.add(r.s + r.n); } assert.equal(seen.size, 20000);
  assert.throws(() => createEncryptedStore({ store: createMemoryStore(), keys: { k1: K() }, current: "k1", randomBytes: (n) => Buffer.alloc(n, 7) }), /rng_failure/, "a constant RNG is refused at construction");
  let calls = 0; const flaky = (n) => (calls++ < 4 ? crypto.randomBytes(n) : Buffer.alloc(n, 9)); const e2 = createEncryptedStore({ store: createMemoryStore(), keys: { k1: K() }, current: "k1", randomBytes: flaky });
  assert.equal(await e2.putIfNew("a", { v: 1 }), true); await assert.rejects(() => e2.putIfNew("b", { v: 2 }), /rng_failure/); await assert.rejects(() => e2.putIfNew("c", { v: 3 }), /rng_failure/, "a RNG that degrades mid-run stops all writes, it does not reuse a nonce");
});
test("S3-07 key rotation: old records stay readable, new writes use the new key, rewrapAll migrates under CAS, a retired key then cannot read", async () => {
  const base = createMemoryStore(), k1 = K(), k2 = K(); const a = createEncryptedStore({ store: base, keys: { k1 }, current: "k1" }); for (let i = 0; i < 5; i++) await a.putIfNew("r" + i, { i });
  const b = createEncryptedStore({ store: base, keys: { k1, k2 }, current: "k2" }); assert.deepEqual((await b.get("r3")).value, { i: 3 }); await b.putIfNew("new", { n: 1 }); assert.equal((await base.get("new")).value.kid, "k2"); assert.equal((await base.get("r3")).value.kid, "k1");
  const r = await b.rewrapAll(); assert.deepEqual(r, { changed: 5, failed: 0, contention: 0 }); for (let i = 0; i < 5; i++) assert.equal((await base.get("r" + i)).value.kid, "k2");
  const c = createEncryptedStore({ store: base, keys: { k2 }, current: "k2" }); assert.deepEqual((await c.get("r1")).value, { i: 1 }); const old = createEncryptedStore({ store: base, keys: { k1 }, current: "k1" }); await assert.rejects(() => old.get("r1"), /unknown_key_id/);
  // a concurrent writer wins over a rewrap: the newer value is never overwritten by the stale re-encryption
  const x = createEncryptedStore({ store: base, keys: { k1, k2 }, current: "k1" }); await x.putIfNew("race", { v: "old" }); const y = createEncryptedStore({ store: base, keys: { k1, k2 }, current: "k2" }); const e = await x.get("race");
  await x.putIfMatch("race", { v: "newer" }, e.etag); assert.equal((await y.rewrap("race")).ok, true); assert.deepEqual((await y.get("race")).value, { v: "newer" });
});
test("S3-08 keyringFromEnv: strict parsing, no weak or duplicate keys, current must exist", async () => {
  const b64 = (n) => crypto.randomBytes(n).toString("base64"); const ok = keyringFromEnv({ VD_STORE_KEYS: `k1:${b64(32)},k2:${b64(32)}`, VD_STORE_KEY_CURRENT: "k2" }); assert.equal(ok.current, "k2"); assert.equal(ok.keys.k1.length, 32);
  for (const env of [{}, { VD_STORE_KEYS: `k1:${b64(16)}`, VD_STORE_KEY_CURRENT: "k1" }, { VD_STORE_KEYS: `k1:${b64(32)}`, VD_STORE_KEY_CURRENT: "k9" }, { VD_STORE_KEYS: `k1:${b64(32)},k1:${b64(32)}`, VD_STORE_KEY_CURRENT: "k1" }, { VD_STORE_KEYS: `bad key:${b64(32)}`, VD_STORE_KEY_CURRENT: "k1" }]) assert.throws(() => keyringFromEnv(env));
  assert.throws(() => createEncryptedStore({ store: createMemoryStore(), keys: { k1: Buffer.alloc(31) }, current: "k1" })); assert.throws(() => createEncryptedStore({ store: createMemoryStore(), keys: { k1: K() }, current: "zz" }));
});
test("S3-09 KNOWN LIMIT (documented, not solved): rollback of a record to an OLDER valid ciphertext at the same key is NOT detected by AES-GCM", async () => {
  const { base, enc } = mk(); await enc.putIfNew("acct", { balance: 1 }); const old = (await base.get("acct")).value; const e = await enc.get("acct"); await enc.putIfMatch("acct", { balance: 2 }, e.etag);
  const cur = await base.get("acct"); await base.putIfMatch("acct", old, cur.etag); assert.deepEqual((await enc.get("acct")).value, { balance: 1 }, "this passes today: a storage writer can roll a record back; mitigation needs a trusted counter / the audit chain (S6)");
});
test("S3-10 backup/restore: authenticated bundle restores into an empty store; tamper/truncation/wrong secret refused before any write; never overwrites; dry-run writes nothing", async () => {
  const { base, enc, keys } = mk(); for (let i = 0; i < 6; i++) await enc.putIfNew("tenant/x/" + i, { i }); const S = K(), bundle = await exportBackup({ store: base, secret: S }); assert.equal(bundle.count, 6); assert.ok(!JSON.stringify(bundle).includes('"i":'), "the bundle holds ciphertext only");
  const empty = createMemoryStore(); const dry = await restoreBackup(bundle, { store: empty, secret: S, dryRun: true }); assert.equal(dry.ok, true); assert.equal(empty._size(), 0);
  const r = await restoreBackup(bundle, { store: empty, secret: S }); assert.deepEqual([r.ok, r.written, r.identical], [true, 6, 0]); const enc2 = createEncryptedStore({ store: empty, keys, current: "k1" }); assert.deepEqual((await enc2.get("tenant/x/4")).value, { i: 4 });
  assert.deepEqual((({ ok, written, identical }) => [ok, written, identical])(await restoreBackup(bundle, { store: empty, secret: S })), [true, 0, 6], "second restore is idempotent");
  const refuse = async (b, s = S, why) => { const t = createMemoryStore(); const x = await restoreBackup(b, { store: t, secret: s }); assert.equal(x.ok, false); if (why) assert.equal(x.reason, why); assert.equal(t._size(), 0, "nothing written"); };
  await refuse({ ...bundle, entries: bundle.entries.slice(1) }, S, "bad_bundle"); await refuse({ ...bundle, entries: [...bundle.entries].reverse() }, S, "digest_mismatch"); await refuse({ ...bundle, entries: bundle.entries.map((e, i) => (i ? e : { ...e, value: { ...e.value, c: "AAAA" } })) }, S, "digest_mismatch");
  await refuse({ ...bundle, createdAt: bundle.createdAt - 1 }, S, "bad_mac"); await refuse(bundle, K(), "bad_mac"); await refuse({ ...bundle, mac: "00" }, S, "bad_mac"); await refuse({ ...bundle, entries: [bundle.entries[0], bundle.entries[0]], count: 2 }, S);
  const dup = { ...bundle, entries: bundle.entries.map((e, i) => (i ? e : { ...e, key: "../escape" })) }; assert.equal(verifyBackup(dup, S).ok, false);
  const live = createMemoryStore(); await live.putIfNew("tenant/x/0", { different: true }); const c = await restoreBackup(bundle, { store: live, secret: S }); assert.equal(c.ok, false); assert.deepEqual(c.conflicts, ["tenant/x/0"]); assert.deepEqual((await live.get("tenant/x/0")).value, { different: true }, "existing record NOT overwritten");
  await assert.rejects(() => exportBackup({ store: base, secret: Buffer.alloc(8) }), /secret/);
});
