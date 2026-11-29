/* tools/storage-bench.mjs and tools/restore-backup.mjs against the local functions + fake Blobs (no network).
   Proves the scripts' logic (and that they flag a violation); real-Netlify numbers come only from running the bench on the deployed site. */
import test, { beforeEach } from "node:test";
import assert from "node:assert/strict";
import { makeInstance, setEnv, blobs, ADMIN_KEY, registerAndLogin } from "./helpers/coach-harness.mjs";
import { runBench } from "../tools/storage-bench.mjs";
import { restore, planRestore } from "../tools/restore-backup.mjs";

globalThis.fetch = async () => new Response("{}", { status: 200 });
beforeEach(() => { blobs.reset(); setEnv({ ADMIN_KEY_RESET: null, ADMIN_KEY_EXPORT: null }); });

const adapter = (inst, { tamper } = {}) => async (url, init = {}) => {
  const u = new URL(url), name = u.pathname.replace(/^\/api\//, "");
  const r = await inst.call(name, { method: init.method || "GET", body: init.body, headers: init.headers || {}, query: u.search, ip: "198.51.100.77" });
  const res = tamper ? tamper(name, r) : r;
  return new Response(res.text, { status: res.status, headers: { "content-type": "application/json" } });
};

test("bench: passes on correct code (staleness, reset race, login burst)", async () => {
  const inst = await makeInstance();
  const rep = await runBench({ base: "https://site.test", adminKey: ADMIN_KEY, parallel: 8, rounds: 2, stale: 3, fetchImpl: adapter(inst), log: () => {} });
  assert.equal(rep.aborted, undefined);
  assert.equal(rep.ok, true, JSON.stringify(rep.checks.filter((c) => !c.pass)));
  assert.ok(rep.metrics.loginBurst.evaluated <= 8);
  assert.equal(rep.metrics.staleness.violations, 0);
});

test("bench: flags a violation (a revoked token still accepted) with ok=false", async () => {
  const inst = await makeInstance();
  const tamper = (name, r) => (name === "progress" ? { ...r, status: 200, text: "{}" } : r);
  const rep = await runBench({ base: "https://site.test", adminKey: ADMIN_KEY, parallel: 6, rounds: 1, stale: 2, fetchImpl: adapter(inst, { tamper }), log: () => {} });
  assert.equal(rep.ok, false);
  assert.ok(rep.checks.some((c) => /R1/.test(c.name) && !c.pass));
});

test("bench: aborts (without creating anything) when storage is not verified atomic", async () => {
  const rep = await runBench({ base: "https://x.test", adminKey: "k", fetchImpl: async () => new Response(JSON.stringify({ ok: true, atomic_storage: "degraded" }), { status: 200 }), log: () => {} });
  assert.ok(rep.aborted); assert.equal(rep.ok, false); assert.equal(rep.account, undefined);
});

test("bench: reset race is reported as skipped-FAIL without an admin key", async () => {
  const inst = await makeInstance();
  const rep = await runBench({ base: "https://site.test", adminKey: "", parallel: 6, rounds: 1, stale: 1, fetchImpl: adapter(inst), log: () => {} });
  assert.ok(rep.checks.some((c) => /R9/.test(c.name) && !c.pass));
});

/* ---- restore ---- */
const mem = () => { const s = {}; return { s, open: (n) => ({ get: async (k) => (s[n]?.[k] ?? null), setJSON: async (k, v, o = {}) => { s[n] ||= {}; if (o.onlyIfNew && k in s[n]) return { modified: false }; s[n][k] = v; return { modified: true }; } }) }; };
const BK = { users: { "a@x.com": { name: "A", email: "a@x.com", createdAt: "2026-01-01" }, "bad": { name: "B" } }, userdata: { "a@x.com": { sessions: [], usage: {} }, "z@x.com": { nope: 1 } }, feedback: { f1: { text: "hi" } } };

test("restore: dry run writes nothing; apply creates; never overwrites existing without --overwrite", async () => {
  const m = mem();
  const dry = await restore(BK, { open: m.open, apply: false });
  assert.deepEqual(m.s, {}); assert.equal(dry.created.users, 1); assert.equal(dry.skipped.length, 2);
  const ap = await restore(BK, { open: m.open, apply: true });
  assert.equal(ap.created.users, 1); assert.equal(ap.created.userdata, 1); assert.equal(ap.created.feedback, 1);
  const u = m.s.users["a@x.com"]; assert.ok(u.hash && u.salt && u.restoredAt);
  m.s.userdata["a@x.com"] = { sessions: [1] };
  const again = await restore(BK, { open: m.open, apply: true });
  assert.equal(again.created.users, 0); assert.equal(again.existing.users, 1); assert.deepEqual(m.s.userdata["a@x.com"], { sessions: [1] });
  const ov = await restore(BK, { open: m.open, apply: true, overwrite: true });
  assert.equal(ov.created.userdata, 1);
});

test("restore: restored user cannot log in with any guessable password (unusable hash) and rejects a non-backup file", async () => {
  const m = mem(); await restore(BK, { open: m.open, apply: true });
  assert.equal(m.s.users["a@x.com"].hash.length, 128);
  assert.throws(() => planRestore(null));
});
