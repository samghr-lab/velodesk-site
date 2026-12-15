import { boot, api, say, t, el, $ } from "/app/common.js";
const s = await boot(["employee"]);
let conv = null, poll = null;
const bubble = (who, text) => $("log").append(el("div", { className: "msg " + who, textContent: text }));
function show(d) {
  conv = d.conversationId || conv;
  for (const n of d.notes || []) bubble("bot", n);
  if (d.reply) bubble("bot", d.reply);
  $("steps").replaceChildren(...(d.steps || []).map((x) => el("li", { textContent: x })));
  $("answers").hidden = !(d.answers && d.answers.includes("yes"));
  $("verify").hidden = !(d.phase === "guided" && (!d.state || d.state === "DIAGNOSING")) && d.state !== "VERIFYING";
  $("status").hidden = $("fresh").hidden = !conv; $("f").hidden = !!conv;
  clearTimeout(poll); if (d.phase === "probing") poll = setTimeout(() => call({ action: "status", conversationId: conv }, true), 5000);
}
async function call(body, quiet) {
  const r = await api("/api/bot/message", { method: "POST", body });
  if (!r.ok) return say($("out"), r);
  $("out").textContent = "";
  if (quiet && r.data.phase === "probing") { clearTimeout(poll); poll = setTimeout(() => call(body, true), 5000); return; }
  show(r.data);
}
if (s) {
  if (!s.imageEnabled) { $("img").disabled = true; $("shotoff").hidden = false; }
  $("f").addEventListener("submit", async (e) => {
    e.preventDefault();
    const body = { action: "message", text: $("text").value }, file = $("img").files[0];
    if (file && !$("img").disabled) {
      if (file.size > 2 * 1024 * 1024) return say($("out"), { ok: false, data: { error: "image > 2 MB" } });
      body.image = await new Promise((res, rej) => { const f = new FileReader(); f.onload = () => res(String(f.result).split(",")[1]); f.onerror = rej; f.readAsDataURL(file); });
    }
    bubble("me", body.text); await call(body);
  });
  for (const b of document.querySelectorAll("[data-a]")) b.addEventListener("click", () => { bubble("me", b.textContent); call({ action: b.dataset.a, conversationId: conv }); });
  $("status").addEventListener("click", () => call({ action: "status", conversationId: conv }));
  $("fresh").addEventListener("click", () => { conv = null; clearTimeout(poll); $("log").replaceChildren(); $("steps").replaceChildren(); for (const id of ["answers", "verify", "status", "fresh"]) $(id).hidden = true; $("f").hidden = false; $("f").reset(); });
}
