import { boot, api, say, t, $ } from "/app/common.js";
await boot(null);
$("f").addEventListener("submit", async (e) => {
  e.preventDefault();
  const r = await api("/api/signup", { method: "POST", body: { company: $("company").value, contact: $("contact").value, email: $("email").value, login: $("login").value } });
  say($("out"), r); if (r.ok) { $("saved").hidden = false; $("sc").textContent = r.data.statusCode; $("code").value = r.data.statusCode; $("f").hidden = true; }
});
$("g").addEventListener("submit", async (e) => {
  e.preventDefault();
  const r = await api("/api/signup?code=" + encodeURIComponent($("code").value.trim()));
  $("act").hidden = true; if (!r.ok) return say($("st"), r);
  const d = r.data; $("st").className = d.status === "rejected" ? "bad" : "ok";
  if (d.status === "pending") $("st").textContent = t("su_pending");
  else if (d.status === "rejected") $("st").textContent = t("su_rejected") + (d.reason ? " " + d.reason : "");
  else { $("st").textContent = t("su_accepted").split(" — ")[0] + (d.trialEndsAt ? " · " + t("su_trial") + ": " + d.trialEndsAt.slice(0, 10) : ""); if (d.activationCode) { $("act").hidden = false; $("act").textContent = "login: " + d.login + "\nactivation code: " + d.activationCode; } }
});
