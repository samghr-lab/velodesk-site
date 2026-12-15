import { boot, api, say, t, el, $, stepUpBox } from "/app/common.js";
const s = await boot(["lead", "owner"]);
async function lists() {
  if (s.user.role !== "lead") return;
  const [d, p] = await Promise.all([api("/api/app/devices"), api("/api/app/people")]);
  if (d.ok) $("map").elements.deviceId.replaceChildren(...d.data.devices.filter((x) => x.state === "active").map((x) => el("option", { value: x.deviceId, textContent: x.hostname })));
  if (p.ok) $("map").elements.personId.replaceChildren(...p.data.people.map((x) => el("option", { value: x.personId, textContent: x.name || x.personId })));
}
function result(r, text) {
  $("result").hidden = false; say($("out"), r, r.data.activationCode ? t("giveonce") : t("saved"));
  $("vals").hidden = !text; $("vals").textContent = text || "";
}
async function send(step, form, extra) {
  const body = { step, ...Object.fromEntries(new FormData(form)) };
  const r = await api("/api/onboarding", { method: "POST", body });
  const d = r.data, lines = [];
  if (d.activationCode) lines.push("login: " + d.login, "activation code: " + d.activationCode);
  if (d.inviteError) lines.push("invite: " + d.inviteError);
  if (extra) lines.push(...extra(d));
  result(r, r.ok ? lines.join("\n") : ""); if (r.ok) { form.reset(); if (step === "employee") form.elements.tenantId.value = body.tenantId; await lists(); }
}
if (s) {
  stepUpBox($("mfa"));
  $("employee").elements.tenantId.value = s.user.tenantId;
  if (s.user.owner) $("c-company").hidden = false;
  if (s.user.role === "lead") { $("c-token").hidden = $("c-map").hidden = false; $("leadonly").hidden = true; await lists(); }
  $("company").addEventListener("submit", (e) => { e.preventDefault(); send("company", e.target); });
  $("employee").addEventListener("submit", (e) => { e.preventDefault(); send("employee", e.target); });
  $("map").addEventListener("submit", (e) => { e.preventDefault(); send("device_mapping", e.target); });
  $("token").addEventListener("submit", (e) => {
    e.preventDefault();
    send("device_token", e.target, (d) => (d.enrollmentToken ? [t("steps") + ":", "enrollment token (one use): " + d.enrollmentToken, "platform public key:", d.platformPublicKey || "", "", "1. copy the folder agent\\enterprise to the lab computer",
      "2. run VeloDesk-EnterpriseAgent.ps1 -PlatformUrl " + (location.protocol === "https:" ? location.origin : "https://<platform>") + " (see its header for the parameters)", "3. keep -AllowUnsigned for a lab only"] : []));
  });
}
