/* Tenant isolation, Node authority layer. Evidence: [simulated] (memory store, fake clock). The server-side equivalent of row isolation for THIS stack; it is not Postgres RLS. */
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createMemoryStore } from "../lib/store/cas-store.mjs";
import { createPersonRegistry, ROLES as P_ROLES, samePerson } from "../lib/authority/persons.mjs";
import { createMatrixService, signMatrix, MATRIX_SCHEMA } from "../lib/authority/matrix.mjs";
import { createPermitAuthority, MAX_APPROVAL_TTL_MS } from "../lib/authority/authority.mjs";
import { createAuditChain, sanitize } from "../lib/authority/audit-chain.mjs";
import { runWatcher, heartbeatMissing } from "../lib/authority/watcher.mjs";
import { createDeviceRegistry } from "../lib/identity/device.mjs";
import { newDeviceKey } from "../lib/integrity/signed-result.mjs";
import { generateSigningKey } from "../lib/integrity/manifest.mjs";
import { ROLES as REG_ROLES, requiredRolesFor } from "../lib/business/fix-registry.mjs";
import { createAgentPermitIssuerFor } from "../lib/business/agent-permit-contract.mjs";
import { newRequestId, newRunId } from "../lib/business/ids.mjs";

const T = "acme-corp", guid = () => crypto.randomUUID();
const NORMAL = new Set(["dns", "audio", "explorer", "update"]);
const classify = (f) => NORMAL.has(f) ? { allowed: true, sensitivity: "normal", requiredRoles: requiredRolesFor("normal") } : f === "network" ? { allowed: true, sensitivity: "high", requiredRoles: requiredRolesFor("high") } : { allowed: false, reason: "not_owner_confirmed" };

async function world({ realClock = false, windows } = {}) {
  const store = createMemoryStore(), clock = { t: 1_800_000_000_000 }, now = realClock ? () => Date.now() : () => clock.t;
  const chain = createAuditChain({ store, now }); const audit = chain.sink;
  const persons = createPersonRegistry({ store, now, audit }), devices = createDeviceRegistry({ store, now, audit });
  const matrices = createMatrixService({ store, persons, classify, now, audit });
  const authority = createPermitAuthority({ store, persons, matrices, devices, classify, now, audit, auditStrict: async () => true, ...(windows ? { windows } : {}) });
  const mk = async (role, extra = {}) => (await persons.ensurePerson({ tenantId: T, entraObjectId: guid(), role, actor: "admin:setup", ...extra })).personId;
  const P = { tech1: await mk("technician"), tech2: await mk("technician"), lead1: await mk("lead"), lead2: await mk("lead"), emp: await mk("employee") };
  const sk = generateSigningKey(); P.admin = await mk("lead", { capabilities: ["sign_matrix", "revoke_approval"], signingPublicKeyPem: sk.publicKeyPem });
  const dk = newDeviceKey(); await devices.addAllowList({ tenantId: T, hostnames: ["pc-1"], actor: "admin:setup" });
  const tok = (await devices.issueEnrollmentToken({ tenantId: T, deviceClass: "managed", actor: "admin:setup" })).token;
  const en = await devices.enroll({ token: tok, publicKeyPem: dk.publicKeyPem, keyStorage: "tpm", hostname: "pc-1" });
  return { store, clock, now, chain, persons, devices, matrices, authority, P, sk, deviceId: en.deviceId };
}
let idem = 0; const req = (w, who, fixId = "dns", o = {}) => w.authority.requestAgentApproval(T, { ticketId: 7, fixId, command: fixId === "dns" ? "ipconfig /flushdns" : fixId === "network" ? "ipconfig /release; ipconfig /renew; ipconfig /flushdns; netsh winsock reset" : fixId === "audio" ? "Restart-Service Audiosrv -Force" : "x", deviceRef: w.deviceId, requesterRef: who, idempotencyKey: "k" + ++idem, ...o });
const spend = (w, id, runId = newRunId(), requesterRef) => w.authority.spendAgentApproval(T, { approvalId: id, ticketId: 7, deviceRef: w.deviceId, runId, requesterRef });
const matrixFor = (w, o = {}) => ({ schema: MATRIX_SCHEMA, tenantId: T, version: 1, notBefore: w.clock.t - 1000, notAfter: w.clock.t + 86400_000 * 30, signedBy: w.P.admin, fixes: { dns: { mode: "standing", deviceClasses: ["managed"], maxRisk: "low" }, audio: { mode: "per_request" } }, namedApprovers: { network: [w.P.lead1] }, ...o });


const U = "globex-inc";
/* a second tenant living in the SAME store, with its own persons and device */
async function twoTenants() {
  const w = await world();
  const mkU = async (role, extra = {}) => (await w.persons.ensurePerson({ tenantId: U, entraObjectId: guid(), role, actor: "admin:setup", ...extra })).personId;
  const PU = { tech: await mkU("technician"), lead: await mkU("lead"), emp: await mkU("employee") };
  const dk = newDeviceKey(); await w.devices.addAllowList({ tenantId: U, hostnames: ["pc-u1"], actor: "admin:setup" });
  const tok = (await w.devices.issueEnrollmentToken({ tenantId: U, deviceClass: "managed", actor: "admin:setup" })).token;
  const en = await w.devices.enroll({ token: tok, publicKeyPem: dk.publicKeyPem, keyStorage: "tpm", hostname: "pc-u1" });
  assert.ok(en.deviceId, JSON.stringify(en));
  return { w, PU, deviceU: en.deviceId };
}
const reqU = (w, tenant, who, deviceRef, fixId = "dns", key = "k-" + Math.random()) => w.authority.requestAgentApproval(tenant, { ticketId: 7, fixId, command: "ipconfig /flushdns", deviceRef, requesterRef: who, idempotencyKey: key });
const GHOST = "AP-" + "0".repeat(32);

test("TI-01 an approval of tenant T is invisible and untouchable from tenant U; every answer equals the answer for an id that does not exist", async () => {
  const { w, PU } = await twoTenants(); const a = (await req(w, w.P.tech1, "dns")).approvalId;
  const beforeData = JSON.stringify((await w.store.list("")).filter((e) => !e.key.startsWith("audit/")).map((e) => [e.key, e.value])); const auditBefore = (await w.chain.entries()).length;
  const calls = [(id) => w.authority.readAgentApproval(U, id), (id) => w.authority.decide(U, id, { approverPersonId: PU.lead, decision: "approve" }),
    (id) => w.authority.decide(U, id, { approverPersonId: PU.tech, decision: "reject" }), (id) => w.authority.revoke(U, id, { actorPersonId: PU.lead }),
    (id) => w.authority.spendAgentApproval(U, { approvalId: id, ticketId: 7, deviceRef: "pc-u1", runId: newRunId(), requesterRef: PU.tech })];
  for (const [i, c] of calls.entries()) { const real = await c(a), ghost = await c(GHOST); assert.deepEqual(real, ghost, "call " + i + ": T's id must look exactly like a missing id"); assert.ok(!JSON.stringify(real).includes("ipconfig"), "call " + i); }
  const data = async () => JSON.stringify((await w.store.list("")).filter((e) => !e.key.startsWith("audit/")).map((e) => [e.key, e.value]));
  assert.equal(await data(), beforeData, "no approval, person, device or permit record changed (audit appends are checked separately)");
  const added = (await w.chain.entries()).slice(auditBefore).filter((e) => !(e.type === "approval_requested" && e.data.approvalId === a)); /* T's own creation event may be appended after the snapshot (audit writes are not awaited by the request path) */
  for (const e of added) { assert.equal(e.tenantId, U, "refused attempts are logged under the caller's tenant: " + e.type); assert.ok(!JSON.stringify(e).includes(a), "and never mention T's approval id: " + e.type); }
  assert.equal((await w.authority.readAgentApproval(T, a)).state, "pending", "non-vacuity: the approval is alive in its own tenant");
});
test("TI-02 persons do not cross: a person of one tenant is nobody in the other (as requester, approver, or actor)", async () => {
  const { w, PU, deviceU } = await twoTenants();
  assert.equal(await w.persons.getActive(w.P.tech1, U), null); assert.equal(await w.persons.getActive(PU.tech, T), null);
  assert.equal((await reqU(w, U, w.P.tech1, deviceU)).error, "requester_not_active_person", "T's technician cannot request in U");
  assert.equal((await reqU(w, T, PU.tech, w.deviceId)).error, "requester_not_active_person", "U's technician cannot request in T");
  const a = (await req(w, w.P.tech1, "dns")).approvalId;
  const r = await w.authority.decide(T, a, { approverPersonId: PU.lead, decision: "approve" }); assert.notEqual(r.ok, true, JSON.stringify(r));
  assert.equal((await w.authority.readAgentApproval(T, a)).state, "pending", "a lead of tenant U approved nothing in T");
});
test("TI-03 devices do not cross: a device of tenant T cannot be used in U, nor U's in T", async () => {
  const { w, PU, deviceU } = await twoTenants();
  assert.equal((await reqU(w, U, PU.tech, w.deviceId)).error, "device_not_active", "T's device in U");
  assert.equal((await reqU(w, T, w.P.tech1, deviceU)).error, "device_not_active", "U's device in T");
  const a = (await req(w, w.P.tech1, "dns")).approvalId; await w.authority.decide(T, a, { approverPersonId: w.P.tech2, decision: "approve" });
  const s = await w.authority.spendAgentApproval(T, { approvalId: a, ticketId: 7, deviceRef: deviceU, runId: newRunId(), requesterRef: w.P.tech1 }); assert.equal(s.spent, false, "approved in T, spent from U's device");
  assert.equal((await spend(w, a, newRunId(), w.P.tech1)).spent, true, "non-vacuity: the right device spends it");
});
test("TI-04 a matrix signed for tenant T cannot be activated for U, and T's standing rules never apply in U", async () => {
  const { w, PU, deviceU } = await twoTenants();
  const signed = signMatrix(matrixFor(w), w.sk.privateKeyPem);
  const bad = await w.matrices.activate(signed, U); assert.equal(bad.ok, false, JSON.stringify(bad)); assert.equal(await w.matrices.current(U), null);
  assert.equal((await w.matrices.activate(signed, T)).ok, true);
  assert.equal((await w.matrices.standing(U, "dns", "managed")).standing, false, "T standing rule does not exist in U");
  const own = await reqU(w, T, w.P.tech1, w.deviceId, "dns", "std-1"); assert.equal((await w.authority.readAgentApproval(T, own.approvalId)).state, "approved", "non-vacuity: standing applies in T");
  const other = await reqU(w, U, PU.tech, deviceU, "dns", "std-2"); assert.equal((await w.authority.readAgentApproval(U, other.approvalId)).state, "pending", "same fix in U is NOT auto-approved by T's matrix");
});
test("TI-05 the same idempotency key in two tenants gives two different approvals", async () => {
  const { w, PU, deviceU } = await twoTenants();
  const a = await reqU(w, T, w.P.tech1, w.deviceId, "dns", "same-key"), b = await reqU(w, U, PU.tech, deviceU, "dns", "same-key");
  assert.ok(a.approvalId && b.approvalId); assert.notEqual(a.approvalId, b.approvalId);
  assert.equal((await reqU(w, T, w.P.tech1, w.deviceId, "dns", "same-key")).approvalId, a.approvalId, "and a replay within a tenant still returns that tenant's own approval");
});
test("TI-06 every stored approval sits under its own tenant's key and carries that tenant id", async () => {
  const { w, PU, deviceU } = await twoTenants();
  for (let i = 0; i < 3; i++) { await reqU(w, T, w.P.tech1, w.deviceId, "dns", "t" + i); await reqU(w, U, PU.tech, deviceU, "dns", "u" + i); }
  const apv = (await w.store.list("apv/")); assert.equal(apv.length, 6, "non-vacuity");
  for (const e of apv) assert.equal(e.key.split("/")[1], e.value.tenantId, e.key);
  assert.equal(apv.filter((e) => e.value.tenantId === T).length, 3); assert.equal(apv.filter((e) => e.value.tenantId === U).length, 3);
});
test("TI-07 hostile tenant ids are refused before they can build a store key (traversal, case, separators, length, non-strings)", async () => {
  const { w } = await twoTenants();
  for (const bad of ["../acme-corp", "acme-corp/", "acme-corp/..", "acme/corp", " acme-corp", "acme-corp ", "ac", "a".repeat(65), "", null, undefined, 7, {}, ["acme-corp"], "acme-corp\n", "acme\u0000corp"]) {
    const r = await w.authority.requestAgentApproval(bad, { ticketId: 7, fixId: "dns", command: "ipconfig /flushdns", deviceRef: w.deviceId, requesterRef: w.P.tech1, idempotencyKey: "x-" + Math.random() });
    assert.equal(r.error, "bad_request", JSON.stringify(bad));
  }
  assert.equal((await w.store.list("apv/")).length, 0, "no key was written");
});
test("TI-08 audit events carry their own tenant, and tenant U's operations never mention tenant T's ids", async () => {
  const { w, PU, deviceU } = await twoTenants(); const a = (await req(w, w.P.tech1, "dns")).approvalId; await reqU(w, U, PU.tech, deviceU, "dns", "ua");
  await w.authority.decide(U, a, { approverPersonId: PU.lead, decision: "approve" }); /* a refused crossing attempt */
  const es = await w.chain.entries(); assert.ok(es.length > 0, "non-vacuity");
  const forU = es.filter((e) => e.tenantId === U); assert.ok(forU.length > 0);
  for (const e of forU) assert.ok(!JSON.stringify(e).includes(a), "an event of tenant U mentions T's approval id: " + e.type);
  assert.equal((await w.chain.verify()).ok, true);
});
test("TI-09 hostile tenant ids (array that coerces to T's name, traversal) reach nothing on the read/decide/spend/revoke/ensurePerson paths", async () => {
  const { w, PU } = await twoTenants(); const a = (await req(w, w.P.tech1, "dns")).approvalId;
  const store0 = JSON.stringify((await w.store.list("")).filter((e) => !e.key.startsWith("audit/")).map((e) => [e.key, e.value]));
  for (const bad of [[T], { toString: () => T }, new String(T), T + "/../" + T, T + "\n"]) {
    assert.equal((await w.authority.readAgentApproval(bad, a)).state, undefined, "read " + String(bad));
    assert.notEqual((await w.authority.readAgentApproval(bad, a)).state, "pending");
    assert.equal((await w.authority.decide(bad, a, { approverPersonId: w.P.tech2, decision: "approve" })).ok, false, "decide " + String(bad));
    assert.equal((await w.authority.spendAgentApproval(bad, { approvalId: a, ticketId: 7, deviceRef: "pc-1", runId: newRunId(), requesterRef: w.P.tech1 })).spent, false, "spend " + String(bad));
    assert.equal((await w.persons.ensurePerson({ tenantId: bad, entraObjectId: guid(), role: "employee", actor: "admin:setup" })).ok, false, "ensurePerson " + String(bad));
  }
  assert.equal(JSON.stringify((await w.store.list("")).filter((e) => !e.key.startsWith("audit/")).map((e) => [e.key, e.value])), store0, "nothing written");
  assert.equal((await w.authority.readAgentApproval(T, a)).state, "pending", "non-vacuity: alive in its own tenant");
});
