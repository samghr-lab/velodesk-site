/* B1: signed Agent results (velodesk-agent-result/2): signature + server-issued one-time nonce + device binding.
   The device signs the canonical JSON of EVERY field except `sig`, with its private key (created on the device, B2). The server verifies with the public key it registered
   for that deviceId, then burns the nonce atomically. A valid signature proves WHICH enrolled device produced the result and that it answers THIS challenge.
   It does NOT prove the content is true (a compromised device signs lies); the content stays untrusted data and keeps going through lib/fix/agent-result.mjs. */
import crypto from "node:crypto";
import { canonicalJson, verifyBytes, signBytes } from "./manifest.mjs";
import { randomToken, hashToken } from "../store/cas-store.mjs";
import { IDS } from "../fix/catalog.mjs";

export const RESULT_SCHEMA_V2 = "velodesk-agent-result/2";
export const RESULT_SCHEMA_V3 = "velodesk-agent-result/3"; // same signing rules; the shape is checked by lib/fix/result-v3.mjs (LEGACY since Phase 2: still verified, no longer produced)
export const RESULT_SCHEMA_V4 = "velodesk-agent-result/4"; // same signing rules; new status vocabulary + verification[]; shape and verdict in lib/fix/result-v4.mjs
export const DEVICE_ID_RE = /^dv_[0-9a-f]{32}$/, NONCE_RE = /^[A-Za-z0-9_-]{43}$/;
/* Same shape as lib/business/ids.mjs RUN_ID_RE (this file must not import Business modules: tests/edition-boundary.test.mjs; tests/b1-integrity.test.mjs keeps the two in step). */
export const RUN_ID_RE = /^rn_[0-9a-f]{32}$/;
const isRunId = (x) => typeof x === "string" && RUN_ID_RE.test(x);
export const CHALLENGE_TTL_MS = 15 * 60 * 1000;
/* Owner decision 2026-11-25 (D6.4): the server checks `issuedAt` (the device clock) against ITS clock. A device may run this far ahead/behind; anything outside is refused BEFORE the nonce is burnt,
   so a skewed laptop does not waste its challenge, and an old signed result cannot be dressed up as a new one. */
export const RESULT_CLOCK_SKEW_MS = 10 * 60 * 1000;
const ISO_Z = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;

/* Challenges: the server issues {nonce} bound to (deviceId, runId, fixId); valid once, short-lived. Only a hash of the nonce is stored. */
export function createChallengeService({ store, now = () => Date.now(), ttlMs = CHALLENGE_TTL_MS } = {}) {
  if (!store) throw new Error("store required");
  const key = (nonce) => "chal/" + hashToken(nonce);
  return {
    now: () => now(),
    async issue({ deviceId, runId, fixId }) {
      if (!DEVICE_ID_RE.test(deviceId || "")) throw new Error("bad deviceId");
      if (!isRunId(runId)) throw new Error("bad runId");
      if (!IDS.includes(fixId)) throw new Error("bad fixId");
      const nonce = randomToken(32), exp = now() + (Number.isFinite(ttlMs) && ttlMs > 0 ? Math.min(ttlMs, CHALLENGE_TTL_MS) : CHALLENGE_TTL_MS);
      if (!(await store.putIfNew(key(nonce), { deviceId, runId, fixId, exp, iat: now(), state: "open" }))) throw new Error("nonce collision");
      return { nonce, expiresAt: new Date(exp).toISOString() };
    },
    /* One winner under any number of parallel calls (putIfMatch on the etag). */
    async consume(nonce, { deviceId, runId, fixId, issuedAtMs, skewMs = RESULT_CLOCK_SKEW_MS }) {
      if (typeof nonce !== "string" || !NONCE_RE.test(nonce)) return { ok: false, reason: "bad_nonce" };
      const e = await store.get(key(nonce)); if (!e) return { ok: false, reason: "unknown_nonce" };
      const c = e.value;
      if (c.state !== "open") return { ok: false, reason: "nonce_used" };
      if (now() >= c.exp) return { ok: false, reason: "nonce_expired" };
      if (c.deviceId !== deviceId || c.runId !== runId || c.fixId !== fixId) return { ok: false, reason: "challenge_mismatch" };
      if (Number.isFinite(issuedAtMs) && Number.isFinite(c.iat) && issuedAtMs < c.iat - skewMs) return { ok: false, reason: "issued_before_challenge" }; /* signed before this challenge existed: cannot answer it */
      const won = await store.putIfMatch(key(nonce), { ...c, state: "used", usedAt: now() }, e.etag);
      return won ? { ok: true } : { ok: false, reason: "nonce_used" };
    },
  };
}

/* Reference signer (what the device does; the real Agent does it in PowerShell/CNG, B2). Used by tests and as the byte-exact spec of the signed payload. */
export function signResult(result, privateKeyPem) {
  const { sig, ...rest } = result;
  return { ...rest, sig: signBytes(canonicalJson(rest), privateKeyPem) };
}

/* raw = the parsed JSON object EXACTLY as received (not the sanitised copy). expect = what the server asked for. */
export async function verifySignedResult(raw, { devicePublicKeyPem, challenges, expect }) {
  const no = (reason) => ({ ok: false, reason });
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return no("not_an_object");
  if (raw.schema !== RESULT_SCHEMA_V2 && raw.schema !== RESULT_SCHEMA_V3 && raw.schema !== RESULT_SCHEMA_V4) return no("unsigned_schema");
  const { sig, ...rest } = raw;
  if (typeof sig !== "string") return no("missing_signature");
  if (!DEVICE_ID_RE.test(raw.deviceId || "") || !isRunId(raw.runId) || !NONCE_RE.test(raw.nonce || "")) return no("bad_identifiers");
  if (!expect || raw.deviceId !== expect.deviceId) return no("device_mismatch");
  if (raw.runId !== expect.runId) return no("run_mismatch");
  if (raw.mode !== expect.fixId) return no("fix_mismatch");
  if (!devicePublicKeyPem) return no("device_key_unknown");
  let text; try { text = canonicalJson(rest); } catch { return no("not_canonical"); }
  if (!verifyBytes(text, sig, devicePublicKeyPem)) return no("bad_signature");
  /* issuedAt: required, ISO-8601 UTC; not in the future (beyond the skew) and not older than any live challenge could allow. Checked after the signature (it is signed) and BEFORE the nonce is consumed. */
  if (typeof raw.issuedAt !== "string" || !ISO_Z.test(raw.issuedAt) || !Number.isFinite(Date.parse(raw.issuedAt))) return no("issued_at_invalid");
  const issuedAtMs = Date.parse(raw.issuedAt), nowMs = typeof challenges.now === "function" ? challenges.now() : Date.now();
  if (issuedAtMs > nowMs + RESULT_CLOCK_SKEW_MS) return no("issued_in_future");
  if (issuedAtMs < nowMs - CHALLENGE_TTL_MS - RESULT_CLOCK_SKEW_MS) return no("issued_expired");
  const c = await challenges.consume(raw.nonce, { deviceId: raw.deviceId, runId: raw.runId, fixId: raw.mode, issuedAtMs });
  return c.ok ? { ok: true, deviceId: raw.deviceId, runId: raw.runId } : no(c.reason);
}
/* Reference device key: ECDSA P-256, the type Windows CNG/.NET can create and keep non-exportable (B2). Ed25519 keys also verify. */
export const newDeviceKey = (type = "p256") => { const { privateKey, publicKey } = type === "ed25519" ? crypto.generateKeyPairSync("ed25519") : crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" }); return { privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }), publicKeyPem: publicKey.export({ type: "spki", format: "pem" }) }; };
