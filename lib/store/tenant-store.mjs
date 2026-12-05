/* S2: a store view that can only see ONE company. Every key is prefixed "t/<tenantId>/", so code that holds a scoped store cannot read or write another company's data by
   construction (not by remembering to compare record.tenantId). Same interface as cas-store. Global registries (person/, dev/, fp/, enr/) are NOT yet moved behind it: for them the
   tenant check on the record remains the only isolation (stated in the S2 report). */
const TENANT_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{2,63}$/;
const KEY_RE = /^[A-Za-z0-9][A-Za-z0-9_\-./]{0,200}$/;
export function scopedStore(store, tenantId) {
  if (!store || typeof tenantId !== "string" || !TENANT_RE.test(tenantId)) throw new Error("store and a valid tenantId required");
  const base = "t/" + tenantId + "/";
  const k = (key) => { if (typeof key !== "string" || !KEY_RE.test(key) || key.includes("..") || key.includes("//") || key.endsWith("/") && key.length > 200) throw new Error("bad_key"); return base + key; };
  return {
    tenantId,
    async get(key) { return store.get(k(key)); },
    async putIfNew(key, v) { return store.putIfNew(k(key), v); },
    async putIfMatch(key, v, etag) { return store.putIfMatch(k(key), v, etag); },
    async deleteIfMatch(key, etag) { return store.deleteIfMatch(k(key), etag); },
    rawKey(key) { return k(key); },
    async list(prefix = "") { if (prefix && !KEY_RE.test(prefix)) throw new Error("bad_key"); return (await store.list(base + prefix)).map((e) => ({ ...e, key: e.key.slice(base.length) })); },
  };
}
