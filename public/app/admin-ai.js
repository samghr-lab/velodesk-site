import { boot, api, say, t, el, $, stepUpBox, paint } from "/app/common.js";
const SLOTS = [["l1", "L1 (bot)"], ["l2", "L2"], ["fallback", "Fallback"]], PROVIDERS = [["gemini", "Gemini"], ["anthropic", "Claude"], ["openai", "OpenAI GPT"]];
const s = await boot("owner");
let cur = null;
const sync = () => { $("demo").hidden = $("mode").value !== "DEMO_FREE_AI"; };
function render(d) {
  cur = d; $("mode").value = d.mode || ""; $("ack").checked = d.acknowledgeUnpaidTerms; $("billed").checked = d.providers.gemini.billed; sync();
  $("slots").replaceChildren(...SLOTS.map(([id, title]) => {
    const slot = d.slots[id];
    const none = el("option", { value: "", textContent: "—" });
    const prov = el("select", { id: id + "-p" }, none, ...PROVIDERS.map(([v, n]) => el("option", { value: v, textContent: n })));
    const model = el("input", { id: id + "-m", value: slot ? slot.model : "", dir: "ltr" });
    prov.value = slot ? slot.provider : "";
    prov.addEventListener("change", () => { model.value = prov.value ? d.providers[prov.value].defaultModel : ""; });
    const out = el("p");
    const test = el("button", { type: "button", className: "alt", on: { click: async () => {
      const body = { provider: prov.value, model: model.value }, k = $("key-" + prov.value); if (k && k.value) body.apiKey = k.value;
      const r = await api("/api/admin/ai-settings/test", { method: "POST", body });
      say(out, { ok: r.ok && r.data.ok === true, data: r.data, status: r.status }, "✓ " + (r.data.ms ?? "") + " ms");
    } } }); test.dataset.i18n = "test";
    const lp = el("label"), lm = el("label"); lp.dataset.i18n = "provider"; lm.dataset.i18n = "model";
    return el("div", { className: "card" }, el("h2", { textContent: title }), lp, prov, lm, model, test, out);
  }));
  $("keys").replaceChildren(...PROVIDERS.flatMap(([v, n]) => {
    const p = d.providers[v], lab = el("label", { textContent: n + " — " + (p.hasKey ? p.maskedKey : t("unset")) }), hint = el("span", { className: "mute" }); hint.dataset.i18n = "apikey";
    return [lab, hint, el("input", { id: "key-" + v, type: "password", autocomplete: "off", dir: "ltr" })];
  }));
  paint();
}
if (s) {
  stepUpBox($("mfa"));
  const r = await api("/api/admin/ai-settings"); if (r.ok) render(r.data); else say($("out"), r);
  $("mode").addEventListener("change", sync);
  $("save").addEventListener("click", async () => {
    const patch = { mode: $("mode").value || null, acknowledgeUnpaidTerms: $("ack").checked, slots: {}, keys: {} };
    for (const [id] of SLOTS) patch.slots[id] = $(id + "-p").value ? { provider: $(id + "-p").value, model: $(id + "-m").value.trim() } : null;
    for (const [v] of PROVIDERS) { const k = $("key-" + v).value.trim(); if (k) patch.keys[v] = { apiKey: k }; }
    if (patch.keys.gemini || cur.providers.gemini.hasKey) patch.keys.gemini = { ...patch.keys.gemini, billed: $("billed").checked };
    const res = await api("/api/admin/ai-settings", { method: "PUT", body: patch });
    if (res.ok) render(res.data.settings);
    say($("out"), res);
  });
}
