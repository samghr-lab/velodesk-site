/* D6.4 (owner decision): the server checks the signed issuedAt and refuses out-of-range values. [simulated]: fake clock, Node crypto as the device. */
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createMemoryStore } from "../lib/store/cas-store.mjs";
import { createChallengeService, signResult, newDeviceKey, verifySignedResult, RESULT_SCHEMA_V2, RESULT_CLOCK_SKEW_MS, CHALLENGE_TTL_MS } from "../lib/integrity/signed-result.mjs";
import { newRunId } from "../lib/business/ids.mjs";

const T0 = 1_800_000_000_000, MIN = 60_000;
async function env(issuedAt, { advance = 0, skipIssuedAt = false } = {}) {
  const clock = { t: T0 }, store = createMemoryStore(), ch = createChallengeService({ store, now: () => clock.t }), key = newDeviceKey();
  const deviceId = "dv_" + crypto.randomBytes(16).toString("hex"), runId = newRunId(), fixId = "dns";
  const { nonce } = await ch.issue({ deviceId, runId, fixId });
  clock.t += advance;
  const body = { schema: RESULT_SCHEMA_V2, mode: fixId, outcome: "completed", adminRun: false, command: "ipconfig /flushdns", after: ["ok"], runId, nonce, deviceId, ...(skipIssuedAt ? {} : { issuedAt: typeof issuedAt === "number" ? new Date(issuedAt).toISOString() : issuedAt }) };
  const signed = signResult(body, key.privateKeyPem);
  return { ch, signed, args: { devicePublicKeyPem: key.publicKeyPem, challenges: ch, expect: { deviceId, runId, fixId } }, nonce, deviceId, runId, fixId };
}
const vr = (e) => verifySignedResult(e.signed, e.args);

test("IA-01 issuedAt inside the window is accepted", async () => { assert.equal((await vr(await env(T0))).ok, true); });
test("IA-02 missing / malformed issuedAt is refused (issued_at_invalid) and the nonce is NOT consumed", async () => {
  for (const bad of ["yesterday", "2027-01-15", "2027-01-15 08:00:00", "12345", null, "2027-13-45T99:99:99Z", "2027-01-15T08:00:00+01:00"]) { const e = await env(bad); assert.equal((await vr(e)).reason, "issued_at_invalid", String(bad)); assert.equal((await e.ch.consume(e.nonce, { deviceId: e.deviceId, runId: e.runId, fixId: e.fixId })).ok, true, "nonce untouched"); }
  assert.equal((await vr(await env(0, { skipIssuedAt: true }))).reason, "issued_at_invalid");
});
test("IA-03 issuedAt in the future beyond the skew is refused; exactly at the skew is accepted", async () => {
  assert.equal((await vr(await env(T0 + RESULT_CLOCK_SKEW_MS + 1000))).reason, "issued_in_future");
  assert.equal((await vr(await env(T0 + RESULT_CLOCK_SKEW_MS))).ok, true);
});
test("IA-04 issuedAt older than TTL + skew is refused as issued_expired BEFORE the nonce is touched; exactly at the limit it is not this rule", async () => {
  const lim = CHALLENGE_TTL_MS + RESULT_CLOCK_SKEW_MS, e = await env(T0, { advance: lim + 1000 });
  assert.equal((await vr(e)).reason, "issued_expired");
  const e2 = await env(T0, { advance: lim }); assert.notEqual((await vr(e2)).reason, "issued_expired", "at the limit the nonce TTL (a different rule) decides");
});
test("IA-05 an issuedAt from before the challenge was issued (beyond skew) is refused even if recent (issued_before_challenge)", async () => {
  const e = await env(T0 - RESULT_CLOCK_SKEW_MS - 5000); assert.equal((await vr(e)).reason, "issued_before_challenge");
});
test("IA-06 issuedAt cannot be changed after signing (signature covers it)", async () => {
  const e = await env(T0); const t = { ...e.signed, issuedAt: new Date(T0 + MIN).toISOString() }; assert.equal((await verifySignedResult(t, e.args)).reason, "bad_signature");
});
test("IA-07 the skew is exactly 10 minutes (literal, not derived from the constant under test)", async () => {
  assert.equal(RESULT_CLOCK_SKEW_MS, 10 * MIN);
  assert.equal((await vr(await env(T0 + 9 * MIN))).ok, true);
  assert.equal((await vr(await env(T0 + 11 * MIN))).reason, "issued_in_future");
});
