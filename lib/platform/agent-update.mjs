/* S5: secure update of the Device Agent. The owner signs a release manifest OFFLINE with the release key (a P-256 key, separate from the platform execution key and the owner key); the platform
   only stores and serves it and never holds the private key. The Agent verifies manifest + hash with a PINNED release public key, refuses any version that is not newer than the highest it ever installed
   (no rollback), and keeps the previous copy. Publishing also refuses a version that is not newer than the latest published one. Staged rollout / rings are NOT implemented. */
import crypto from "node:crypto";
import { canonicalJson, verifyBytes } from "../integrity/manifest.mjs";
export const RELEASE_SCHEMA = "velodesk-device-agent-release/1";
const KEYS = ["kid", "minVersion", "notBefore", "schema", "sha256", "size", "version"], MAX_SIZE = 2 * 1024 * 1024, SKEW = 120_000;
export function releaseProblem(m) {
  if (!m || typeof m !== "object" || Array.isArray(m)) return "not_object"; const ks = Object.keys(m).sort(); if (ks.length !== KEYS.length || ks.some((k, i) => k !== KEYS[i])) return "unexpected_fields";
  if (m.schema !== RELEASE_SCHEMA) return "bad_schema"; if (!/^[A-Za-z0-9_-]{1,32}$/.test(m.kid || "")) return "bad_kid"; for (const n of ["version", "minVersion", "size", "notBefore"]) if (!Number.isInteger(m[n]) || m[n] < 0) return "bad_" + n;
  if (m.version < 1 || m.minVersion > m.version || !/^[0-9a-f]{64}$/.test(m.sha256 || "") || m.size < 1 || m.size > MAX_SIZE) return "bad_values"; return null;
}
export function createAgentUpdateService({ store, releasePublicKeys, auditStrict, audit = () => {}, now = () => Date.now() } = {}) {
  if (!store || !releasePublicKeys || typeof auditStrict !== "function") throw new Error("store, releasePublicKeys and auditStrict required");
  const no = (reason) => ({ ok: false, reason });
  const checkSig = (manifest, sig) => { const pem = Object.prototype.hasOwnProperty.call(releasePublicKeys, manifest.kid) ? releasePublicKeys[manifest.kid] : null; return !!pem && verifyBytes(canonicalJson(manifest), sig, pem); };
  async function latest() { const p = await store.get("agentrel/latest"); if (!p) return null; const e = await store.get("agentrel/v/" + p.value.version); return e && !releaseProblem(e.value.manifest) && checkSig(e.value.manifest, e.value.sig) ? e.value : null; } // re-verified at every read: a planted record is not served
  return {
    async publish({ manifest, sig, bytes }) {
      const p = releaseProblem(manifest); if (p) return no(p); if (!Buffer.isBuffer(bytes) || bytes.length !== manifest.size || crypto.createHash("sha256").update(bytes).digest("hex") !== manifest.sha256) return no("content_mismatch");
      if (!checkSig(manifest, sig)) return no("bad_signature"); if (manifest.notBefore > now() + SKEW) return no("not_yet_valid");
      const cur = await latest(); if (cur && manifest.version <= cur.manifest.version) return no("not_newer_than_latest");
      try { await auditStrict({ type: "agent_release_published", ts: now(), version: manifest.version, sha256: manifest.sha256, kid: manifest.kid }); } catch { return no("audit_unavailable"); }
      if (!(await store.putIfNew("agentrel/v/" + manifest.version, { manifest, sig, contentBase64: bytes.toString("base64") }))) return no("version_exists");
      for (let i = 0; i < 12; i++) { const e = await store.get("agentrel/latest"); if (e && e.value.version >= manifest.version) return { ok: true, version: manifest.version }; if (e ? await store.putIfMatch("agentrel/latest", { version: manifest.version }, e.etag) : await store.putIfNew("agentrel/latest", { version: manifest.version })) return { ok: true, version: manifest.version }; }
      return no("contention");
    },
    async check({ currentVersion }) { const l = await latest(); if (!l || !Number.isInteger(currentVersion) || l.manifest.version <= currentVersion) return { ok: true, release: null }; return { ok: true, release: { manifest: l.manifest, sig: l.sig } }; },
    async download({ version }) { if (!Number.isInteger(version)) return no("bad_request"); const e = await store.get("agentrel/v/" + version); if (!e || releaseProblem(e.value.manifest) || !checkSig(e.value.manifest, e.value.sig)) return no("not_found"); return { ok: true, contentBase64: e.value.contentBase64 }; },
  };
}
