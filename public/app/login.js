import { boot, api, say, t, $ } from "/app/common.js";
const s = await boot(null);
const home = (u) => (u.role === "employee" ? "/app/support" : "/app/desk");
if (s.user) location.href = home(s.user);
$("f").addEventListener("submit", async (e) => {
  e.preventDefault();
  const r = await api("/api/auth/login", { method: "POST", body: { login: $("user").value, accessKey: $("key").value.trim(), totp: $("totp").value } });
  if (!r.ok) return say($("out"), r);
  const st = (await api("/api/app/status")).data; location.href = st.user ? home(st.user) : "/app/login";
});
$("a1").addEventListener("submit", async (e) => {
  e.preventDefault();
  const r = await api("/api/auth/activate/start", { method: "POST", body: { code: $("code").value.trim() } });
  if (!r.ok) return say($("aout"), r);
  const d = r.data; $("vals").textContent = "login: " + d.login + "\naccess key: " + d.accessKey + "\nTOTP secret: " + d.totpSecret; $("otp").href = d.otpauth; $("secrets").hidden = false; $("user").value = d.login; $("aout").textContent = "";
});
$("a2").addEventListener("submit", async (e) => {
  e.preventDefault();
  const r = await api("/api/auth/activate/confirm", { method: "POST", body: { code: $("code").value.trim(), totp: $("t2").value } });
  say($("aout"), r, t("activated")); if (r.ok) { $("secrets").hidden = true; $("vals").textContent = ""; }
});
