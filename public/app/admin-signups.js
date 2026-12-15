import { boot, api, say, t, el, $, stepUpBox, onLang, paint } from "/app/common.js";
const s = await boot("owner");
let reqs = [], subs = [];
const btn = (key, fn, cls) => el("button", { type: "button", className: cls || "", textContent: t(key), on: { click: fn } });
async function post(path, body) { const r = await api(path, { method: "POST", body }); say($("out"), r); await load(); }
function render() {
  $("reqs").replaceChildren(...reqs.map((r) => {
    const days = el("input", { type: "number", min: 1, max: 90, value: 14, style: "width:5rem" });
    const actions = r.status === "pending" ? [el("label", { textContent: t("days") }), days, btn("accept", () => post("/api/signup/decide", { id: r.id, decision: "accept", trialDays: Number(days.value) })), btn("reject", () => post("/api/signup/decide", { id: r.id, decision: "reject" }), "alt")] : [];
    return el("tr", {}, el("td", {}, el("div", { textContent: r.company }), el("div", { className: "mute", textContent: r.contact + " · " + r.email + " · " + r.login })), el("td", { textContent: r.status + (r.tenantId ? " → " + r.tenantId : "") }), el("td", {}, ...actions));
  }));
  $("subs").replaceChildren(...subs.map((x) => el("tr", {}, el("td", { textContent: (x.name || "") + " (" + x.tenantId + ")" }), el("td", { textContent: x.effective + (x.trialEndsAt ? " · " + x.trialEndsAt.slice(0, 10) : "") }),
    el("td", {}, btn("a_activate", () => post("/api/signup/subscription", { tenantId: x.tenantId, action: "activate" })), btn("a_extend", () => post("/api/signup/subscription", { tenantId: x.tenantId, action: "extend", days: 7 }), "alt"), btn("a_end", () => post("/api/signup/subscription", { tenantId: x.tenantId, action: "end-trial" }), "alt"), btn("a_suspend", () => post("/api/signup/subscription", { tenantId: x.tenantId, action: "suspend" }), "alt")))));
}
async function load() { const [a, b] = await Promise.all([api("/api/signup/list"), api("/api/signup/subscriptions")]); if (a.ok) reqs = a.data.requests; if (b.ok) subs = b.data.subscriptions; render(); paint(); }
if (s) { stepUpBox($("mfa")); onLang(render); await load(); }
