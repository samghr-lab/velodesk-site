/* S1: a store-based fixed-window limiter (holds across serverless instances and restarts; an in-process counter would not). Compare-and-set, so parallel requests cannot all slip under the limit.
   Known limits (stated): one key per (scope, subject, window) is left behind (no delete in the store; a sweep belongs to retention work); under heavy contention a request is REFUSED rather than
   let through unmetered; real Netlify Blobs contention is unmeasured. */
import crypto from "node:crypto";
export function createLimiter({ store, now = () => Date.now() } = {}) {
  if (!store) throw new Error("store required");
  const h = (s) => crypto.createHash("sha256").update(String(s)).digest("hex").slice(0, 32);
  return Object.freeze({
    async hit(scope, key, { max, windowMs }) {
      const w = Math.floor(now() / windowMs), k = "rl/" + scope + "/" + h(key) + "/" + w, retryAfterMs = (w + 1) * windowMs - now();
      for (let i = 0; i < 25; i++) {
        const e = await store.get(k), n = e ? e.value.n : 0;
        if (n >= max) return { ok: false, retryAfterMs };
        if (e ? await store.putIfMatch(k, { n: n + 1 }, e.etag) : await store.putIfNew(k, { n: 1 })) return { ok: true };
      }
      return { ok: false, retryAfterMs: 1000 };
    },
  });
}
/* BIZ-006: the key of an unauthenticated caller. Use the platform's address when present; when it is missing do NOT put everybody into one shared bucket (one noisy caller would lock
   everybody out): fall back to the edge-provided header, then to a per-client fingerprint. A fingerprint is weaker than an address (it can be varied), so subject/device limits still apply. */
export function clientKey(ip, headers = {}) {
  const v = typeof ip === "string" ? ip.trim() : ""; if (v && v !== "unknown" && v.length <= 64) return "ip:" + v;
  const via = String(headers["x-nf-client-connection-ip"] || "").trim(); if (via && via.length <= 64) return "ip:" + via;
  return "fp:" + crypto.createHash("sha256").update(["user-agent", "accept-language", "sec-ch-ua", "accept-encoding"].map((k) => String(headers[k] || "").slice(0, 200)).join("\n")).digest("hex").slice(0, 24);
}
