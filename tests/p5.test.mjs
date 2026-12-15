/* Package 5: self sign-up, owner decision, trial/subscription enforcement. Evidence: [simulated] real loopback server, fake clock, one process. No billing, no e-mail. */
import test from "node:test"; import assert from "node:assert/strict";
import { boot, client } from "./helpers/app-harness.mjs";

const req = { company: "Beta Telecom", contact: "Sara Ben Ali", email: "sara@beta.example", login: "sara" };

test("P5-S1 sign-up: a request creates nothing; only the owner's MFA-confirmed acceptance creates the company; the activation code is shown once; rejection stays rejected", async () => {
  const w = await boot();
  try {
    const anon = client(w), owner = client(w); await owner.activate(w.owner.activationCode, "owner1"); await owner.signIn();
    assert.equal((await anon.call("POST", "/api/signup", req, { origin: "http://evil.example" })).status, 403);
    assert.equal((await anon.call("POST", "/api/signup", { ...req, role: "lead" })).status, 400);
    assert.equal((await anon.call("POST", "/api/signup", { ...req, login: "A B" })).status, 400);
    const sub = await anon.call("POST", "/api/signup", req); assert.equal(sub.status, 201); const { id, statusCode } = sub.data;
    assert.equal((await anon.call("GET", "/api/signup?code=" + statusCode)).data.status, "pending");
    assert.equal((await anon.call("GET", "/api/signup?code=nope")).status, 404);
    assert.equal((await anon.call("GET", "/api/signup/list")).status, 401);
    assert.equal((await owner.call("GET", "/api/app/companies")).data.companies.length, 1, "only the owner's own company exists");
    assert.equal((await owner.call("POST", "/api/signup/decide", { id, decision: "accept", trialDays: 14 })).data.error, "mfa_required");
    await owner.stepUp();
    assert.equal((await owner.call("POST", "/api/signup/decide", { id, decision: "accept", trialDays: 500 })).status, 422);
    const ok = await owner.call("POST", "/api/signup/decide", { id, decision: "accept", trialDays: 14 }); assert.equal(ok.status, 200, ok.text);
    assert.equal((await owner.call("POST", "/api/signup/decide", { id, decision: "reject" })).status, 409, "decided once");
    const st = (await anon.call("GET", "/api/signup?code=" + statusCode)).data; assert.equal(st.status, "accepted"); assert.ok(st.activationCode); assert.equal(st.subscription, "TRIAL");
    assert.equal((await anon.call("GET", "/api/signup?code=" + statusCode)).data.activationCode, undefined, "shown once");
    const lead = client(w); await lead.activate(st.activationCode, "sara"); await lead.signIn();
    assert.equal((await lead.call("GET", "/api/app/status")).data.user.role, "lead");
    assert.equal((await lead.call("GET", "/api/signup/list")).status, 403);
    const s2 = await anon.call("POST", "/api/signup", { ...req, company: "Gamma", login: "gam" }); await owner.stepUp();
    assert.equal((await owner.call("POST", "/api/signup/decide", { id: s2.data.id, decision: "reject", reason: "not now" })).data.status, "rejected");
    const r2 = (await anon.call("GET", "/api/signup?code=" + s2.data.statusCode)).data; assert.deepEqual([r2.status, r2.activationCode], ["rejected", undefined]);
  } finally { await w.app.close(); }
});

test("P5-S2 subscription: trial expiry, suspension and end-trial lock the company's sessions and devices; the owner can extend or activate; the owner's own company is never locked", async () => {
  const w = await boot();
  try {
    const anon = client(w), owner = client(w); await owner.activate(w.owner.activationCode, "owner1"); await owner.signIn(); await owner.stepUp();
    const sub = await anon.call("POST", "/api/signup", req); const acc = await owner.call("POST", "/api/signup/decide", { id: sub.data.id, decision: "accept", trialDays: 7 });
    const T = acc.data.tenantId, st = (await anon.call("GET", "/api/signup?code=" + sub.data.statusCode)).data;
    const lead = client(w); await lead.activate(st.activationCode, "sara"); await lead.signIn();
    const usable = async () => (await lead.call("GET", "/api/desk/tickets")).status === 200;
    assert.equal(await usable(), true);
    const day = 86_400_000; // move the app clock past the trial end
    w.skip(8 * day); await lead.signIn(); const blocked = (await lead.call("GET", "/api/app/status")).data; assert.equal(blocked.blocked, true); assert.equal(await usable(), false, "expired trial");
    await owner.signIn(); await owner.stepUp();
    assert.equal((await owner.call("GET", "/api/app/status")).data.blocked, false, "owner company never blocked");
    assert.equal((await owner.call("POST", "/api/signup/subscription", { tenantId: T, action: "extend", days: 7 })).data.effective, "TRIAL");
    await lead.signIn(); assert.equal(await usable(), true);
    assert.equal((await owner.call("POST", "/api/signup/subscription", { tenantId: T, action: "end-trial" })).data.effective, "SUSPENDED"); assert.equal(await usable(), false);
    assert.equal((await owner.call("POST", "/api/signup/subscription", { tenantId: T, action: "activate" })).data.effective, "ACTIVE"); assert.equal(await usable(), true);
    assert.equal((await owner.call("POST", "/api/signup/subscription", { tenantId: w.owner.tenantId, action: "suspend" })).status, 422);
    assert.equal((await lead.call("POST", "/api/signup/subscription", { tenantId: T, action: "activate" })).status, 403);
    /* devices of a suspended company are refused */
    await owner.call("POST", "/api/signup/subscription", { tenantId: T, action: "suspend" });
    assert.equal(await w.app.services.signup.entitled(T), false);
  } finally { await w.app.close(); }
});

test("P5-M1 manager page: permissions and audit are lead-only and tenant-scoped; device watchers show last detection only", async () => {
  const w = await boot();
  try {
    const anon = client(w), owner = client(w); await owner.activate(w.owner.activationCode, "owner1"); await owner.signIn(); await owner.stepUp();
    const a = await anon.call("POST", "/api/signup", req), b = await anon.call("POST", "/api/signup", { ...req, company: "Other Co", login: "oth" });
    const T = (await owner.call("POST", "/api/signup/decide", { id: a.data.id, decision: "accept" })).data.tenantId; await owner.call("POST", "/api/signup/decide", { id: b.data.id, decision: "accept" });
    const lead = client(w); await lead.activate((await anon.call("GET", "/api/signup?code=" + a.data.statusCode)).data.activationCode, "sara"); await lead.signIn(); await lead.stepUp();
    const emp = await lead.call("POST", "/api/onboarding", { step: "employee", displayName: "E", role: "employee", login: "emp1" });
    assert.equal(emp.status, 201, emp.text); assert.ok(emp.data.activationCode, emp.text); const p = await lead.call("GET", "/api/app/permissions"); assert.equal(p.status, 200, p.text);
    assert.ok(p.data.people.some((x) => x.name === "E" && x.account?.state === "invited"), JSON.stringify(p.data.people)); assert.ok(p.data.audit.length > 0);
    assert.ok(p.data.audit.every((x) => !/other/i.test(JSON.stringify(x))), "no other company's events");
    const e = client(w); await e.activate(emp.data.activationCode, "emp1"); await e.signIn(); assert.equal((await e.call("GET", "/api/app/permissions")).status, 403);
    assert.equal((await owner.call("GET", "/api/app/permissions")).status, 200, "the owner is lead of its own company only");
    assert.ok(p.data.people.every((x) => x.name !== "Owner"));
    const tok = await lead.call("POST", "/api/onboarding", { step: "device_token", hostname: "pc-1" });
    const { newDeviceKey } = await import("../lib/integrity/signed-result.mjs"), k = newDeviceKey();
    const en = await w.app.services.devices.enroll({ token: tok.data.enrollmentToken, publicKeyPem: k.publicKeyPem, keyStorage: "software", hostname: "pc-1", osBuild: "x" }); assert.equal(en.ok, true);
    const dev = (await w.app.services.devices.getActive?.(en.deviceId)); 
    await w.app.services.probes.watchReport({ device: { tenantId: T, deviceId: en.deviceId }, findings: [{ kind: "apipa", at: new Date().toISOString(), result: "detected" }] });
    const row = (await lead.call("GET", "/api/app/devices")).data.devices[0]; assert.equal(row.watch.apipa.result, "detected"); assert.equal(row.watch.disk_low, undefined);
    void dev;
  } finally { await w.app.close(); }
});
