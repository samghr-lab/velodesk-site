/* S1: owner-signed binding  Entra tenant id  ->  VeloHood company.  (ADR S0 D1)
   Why: the id_token says which Entra directory the person came from (`tid`). Nothing may infer the COMPANY from a value the caller controls. A company is reachable through
   Entra only if the platform owner signed exactly this pair; the same Entra tenant can be bound to ONE company, and a company has ONE Entra tenant. Every read re-verifies the
   signature with the pinned owner key and re-checks that the company is still active, so a storage edit cannot create, move or keep a binding.
   Same signing pattern as the company record (canonical JSON, owner key, short submission window). Creating a binding is audited with a STRICT sink first: no durable audit record, no binding.
   Evidence level: [simulated] memory store, fake clock. Not run against Netlify Blobs or a real Entra tenant. */
import { canonicalJson, sha256Hex, verifyBytes, keyFingerprint } from "../integrity/manifest.mjs";

export const BINDING_SCHEMA = "velodesk-tenant-binding/1";
export const MAX_BINDING_SUBMIT_WINDOW_MS = 7 * 24 * 3600 * 1000;
const FUTURE_SKEW_MS = 60_000;
const TENANT_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{2,63}$/, GUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const KEYS = ["schema", "tenantId", "entraTenantId", "issuedAt", "notAfter", "ownerFingerprint"];
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;
const no = (reason, extra = {}) => ({ ok: false, reason, ...extra });

export function bindingProblem(r) {
  if (!isObj(r) || Object.keys(r).some((k) => !KEYS.includes(k)) || KEYS.some((k) => !(k in r))) return "bad_record";
  if (r.schema !== BINDING_SCHEMA) return "bad_schema";
  if (!(typeof r.tenantId === "string" && TENANT_RE.test(r.tenantId))) return "bad_tenant";
  if (!(typeof r.entraTenantId === "string" && GUID_RE.test(r.entraTenantId))) return "bad_entra_tenant"; // lower-case canonical GUID only: the signed bytes must be unambiguous
  if (!Number.isSafeInteger(r.issuedAt) || !Number.isSafeInteger(r.notAfter) || r.issuedAt <= 0) return "bad_times";
  if (!/^[0-9a-f]{64}$/.test(r.ownerFingerprint)) return "bad_fingerprint";
  return null;
}

export function createTenantBindingRegistry({ store, companies, ownerPublicKeyPem, now = () => Date.now(), auditStrict } = {}) {
  if (!store || !companies || typeof companies.isActive !== "function") throw new Error("store and companies required");
  if (typeof auditStrict !== "function") throw new Error("auditStrict required: a binding without a durable audit record is not allowed");
  let ownerFp; try { ownerFp = keyFingerprint(ownerPublicKeyPem); } catch { throw new Error("a valid owner public key is required"); }
  const bk = (t) => "tbind/" + t, ik = (e) => "tbidx/" + e; // by company; by Entra tenant (the uniqueness guard)
  const signedOk = (e) => { try { return e && isObj(e.record) && bindingProblem(e.record) === null && e.record.ownerFingerprint === ownerFp && verifyBytes(canonicalJson(e.record), e.sig, ownerPublicKeyPem); } catch { return false; } };

  async function bind(record, sig) {
    const p = bindingProblem(record); if (p) return no(p);
    if (record.ownerFingerprint !== ownerFp) return no("owner_key_mismatch");
    let text; try { text = canonicalJson(record); } catch { return no("bad_record"); }
    if (!verifyBytes(text, sig, ownerPublicKeyPem)) return no("bad_signature");
    const t = now();
    if (record.issuedAt > t + FUTURE_SKEW_MS) return no("not_yet_valid");
    if (record.notAfter <= t) return no("expired");
    if (record.notAfter <= record.issuedAt || record.notAfter - record.issuedAt > MAX_BINDING_SUBMIT_WINDOW_MS) return no("validity_too_long");
    if (!(await companies.isActive(record.tenantId))) return no("company_not_registered");
    const hash = sha256Hex(Buffer.from(text));
    const byCompany = await store.get(bk(record.tenantId)), byTid = await store.get(ik(record.entraTenantId));
    if (byCompany && byCompany.value.recordHash === hash) { if (!byTid || byTid.value.tenantId !== record.tenantId) return no("index_inconsistent"); return { ok: true, created: false }; } // same signed record again: idempotent
    if (byCompany) return no("company_already_bound");
    if (byTid) return no("entra_tenant_already_bound");
    try { const w = await auditStrict({ type: "tenant_bound", ts: t, tenantId: record.tenantId, entraTenantId: record.entraTenantId, recordHash: hash, ownerFp }); if (!w) throw new Error("not written"); } catch { return no("audit_unavailable"); }
    if (!(await store.putIfNew(ik(record.entraTenantId), { tenantId: record.tenantId, recordHash: hash }))) return no("entra_tenant_already_bound"); // the uniqueness guard goes first: a lost race changes nothing
    if (!(await store.putIfNew(bk(record.tenantId), { record, sig, recordHash: hash, boundAt: t }))) return no("company_already_bound");
    return { ok: true, created: true };
  }

  /* Entra tenant id (from a VERIFIED token or from a login start) -> company id, or null. Fails closed on every inconsistency. */
  async function resolveEntraTenant(entraTenantId) {
    const tid = typeof entraTenantId === "string" ? entraTenantId.toLowerCase() : ""; if (!GUID_RE.test(tid)) return null;
    const i = await store.get(ik(tid)); if (!i) return null;
    const e = await store.get(bk(i.value.tenantId)); if (!e || !signedOk(e.value)) return null;
    if (e.value.record.entraTenantId !== tid || e.value.record.tenantId !== i.value.tenantId || e.value.recordHash !== i.value.recordHash) return null;
    if (!(await companies.isActive(i.value.tenantId))) return null;
    return i.value.tenantId;
  }
  async function entraTenantOf(tenantId) {
    if (!(typeof tenantId === "string" && TENANT_RE.test(tenantId))) return null;
    const e = await store.get(bk(tenantId)); if (!e || !signedOk(e.value) || e.value.record.tenantId !== tenantId) return null;
    const i = await store.get(ik(e.value.record.entraTenantId)); if (!i || i.value.tenantId !== tenantId || i.value.recordHash !== e.value.recordHash) return null;
    return (await companies.isActive(tenantId)) ? e.value.record.entraTenantId : null;
  }
  return Object.freeze({ bind, resolveEntraTenant, entraTenantOf });
}
