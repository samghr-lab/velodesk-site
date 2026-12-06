/* S5: the SIGNED execution request the platform hands to a device. It names WHAT to run only by fixId (the Agent holds the commands itself: no command text ever travels),
   and binds it to company, device, ticket, run, category, approval and the one-time challenge nonce. Signed with the platform EXECUTION key (separate from the Agent release key
   and from the owner key). The Agent verifies it with a PINNED public key. Mirror of the verification in agent/device/VeloDesk-DeviceAgent.ps1 (interop is tested). */
import { signBytes, verifyBytes, canonicalJson } from "../integrity/manifest.mjs";
import { IDS } from "../fix/catalog.mjs";
export const EXEC_SCHEMA = "velodesk-exec-request/1";
export const MAX_EXEC_LIFETIME_MS = 15 * 60_000;
const TENANT = /^[A-Za-z0-9][A-Za-z0-9_-]{2,63}$/, DEV = /^dv_[0-9a-f]{32}$/, RUN = /^rn_[0-9a-f]{32}$/, NONCE = /^[A-Za-z0-9_-]{43}$/, KID = /^[A-Za-z0-9_-]{1,32}$/, APPR = /^[A-Za-z0-9_-]{3,80}$/;
const KEYS = ["approvalId", "category", "deviceId", "fixId", "issuedAt", "kid", "nonce", "notAfter", "runId", "schema", "sig", "tenantId", "ticketNo"];
export function execShapeProblem(r) {
  if (!r || typeof r !== "object" || Array.isArray(r)) return "not_object";
  const ks = Object.keys(r).sort(); if (ks.length !== KEYS.length || ks.some((k, i) => k !== KEYS[i])) return "unexpected_fields";
  if (r.schema !== EXEC_SCHEMA) return "bad_schema"; if (!KID.test(r.kid || "")) return "bad_kid"; if (!TENANT.test(r.tenantId || "")) return "bad_tenant"; if (!DEV.test(r.deviceId || "")) return "bad_device"; if (!RUN.test(r.runId || "")) return "bad_run";
  if (!IDS.includes(r.fixId)) return "bad_fix"; if (!Number.isInteger(r.ticketNo) || r.ticketNo < 1) return "bad_ticket"; if (!NONCE.test(r.nonce || "")) return "bad_nonce";
  if (r.category === "approved") { if (!APPR.test(r.approvalId || "")) return "approval_required"; } else if (r.category === "automatic") { if (r.approvalId !== null) return "approval_not_allowed"; } else return "bad_category";
  if (!Number.isInteger(r.issuedAt) || !Number.isInteger(r.notAfter) || r.notAfter <= r.issuedAt || r.notAfter - r.issuedAt > MAX_EXEC_LIFETIME_MS) return "bad_times";
  return null;
}
export function signExecRequest(fields, { privateKeyPem }) { const body = { schema: EXEC_SCHEMA, ...fields }; const sig = signBytes(canonicalJson(body), privateKeyPem); const full = { ...body, sig }; const p = execShapeProblem(full); if (p) throw new Error("exec_request_" + p); return full; }
/* publicKeys: { kid: pem } (the pinned set). expect: what THIS device knows about itself. */
export function verifyExecRequest(req, { publicKeys, deviceId, tenantId, now = Date.now(), skewMs = 120_000, seenRunIds = new Set() }) {
  const no = (reason) => ({ ok: false, reason }); const p = execShapeProblem(req); if (p) return no(p);
  const pem = publicKeys && Object.prototype.hasOwnProperty.call(publicKeys, req.kid) ? publicKeys[req.kid] : null; if (!pem) return no("unknown_kid");
  const { sig, ...rest } = req; if (!verifyBytes(canonicalJson(rest), sig, pem)) return no("bad_signature");
  if (req.deviceId !== deviceId) return no("wrong_device"); if (req.tenantId !== tenantId) return no("wrong_company");
  if (req.issuedAt > now + skewMs) return no("issued_in_future"); if (now >= req.notAfter) return no("expired"); if (seenRunIds.has(req.runId)) return no("run_already_seen");
  return { ok: true };
}
