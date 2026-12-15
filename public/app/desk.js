import { boot, api, say, t, el, $, onLang, paint } from "/app/common.js";
const s = await boot(["technician", "lead"]);
let tickets = [], devices = [], opened = null;
const lead = s && s.user.role === "lead";
const btn = (key, fn, cls) => el("button", { type: "button", className: cls || "", textContent: t(key), on: { click: fn } });
async function act(id, action, body = {}) {
  const r = await api("/api/desk/tickets/" + id + "/" + action, { method: "POST", body });
  say($("out"), r); await load(); if (opened === id) await openTicket(id);
  return r;
}
async function openTicket(id) {
  const r = await api("/api/desk/tickets/" + id); if (!r.ok) return say($("out"), r);
  const k = r.data.record, box = $("detail"), note = el("p"); opened = id; box.hidden = false;
  const section = (title, v) => (v && (typeof v !== "object" || Object.keys(v).length) ? [el("h2", { textContent: title }), el("pre", { textContent: typeof v === "string" ? v : JSON.stringify(v, null, 2) })] : []);
  const buttons = [];
  if (lead && ["ESCALATED_L2", "PENDING_APPROVAL"].includes(k.state)) {
    const approve = btn("approve", async () => {
      const res = await api("/api/desk/tickets/" + id + "/approve", { method: "POST", body: { approve: true } });
      say(note, res, res.data.run && res.data.run.queued ? t("queued") : t("saved") + (res.data.run ? " (" + res.data.run.reason + ")" : "")); await load();
    });
    approve.disabled = !k.proposedFix; buttons.push(approve, btn("refuse", () => act(id, "approve", { approve: false }), "alt"));
  }
  if (["ESCALATED_L2", "PENDING_APPROVAL", "IN_PROGRESS_L2"].includes(k.state)) {
    const tv = btn("tv", async () => {
      const res = await api("/api/desk/tickets/" + id + "/remote-session", { method: "POST", body: { purpose: "L2 support", startedAt: new Date().toISOString() } });
      if (!res.ok || !res.data.connectUrl) return say(note, res);
      note.replaceChildren(el("span", { textContent: t("tvlink") + ": " }), el("a", { href: res.data.connectUrl, textContent: res.data.connectUrl }));
      location.href = res.data.connectUrl;
    }, "alt");
    tv.disabled = !k.teamviewerClientId; buttons.push(tv);
  }
  if (k.state === "ESCALATED_L2") buttons.push(btn("take", () => act(id, "take"), "alt"));
  if (k.state === "IN_PROGRESS_L2") buttons.push(btn("resolve", () => act(id, "resolve"), "alt"));
  box.replaceChildren(el("h2", { textContent: "#" + k.id + " · " + k.state + " · " + k.level }), el("p", { textContent: k.summary }), ...buttons, note,
    ...section("L2 Handoff Bundle", k.handoff), ...section("L2 summary", k.l2Summary), ...section("Proposed fix", k.proposedFix), ...section("Diagnostics", k.diagnostics), ...section("Attempts", k.attempts), ...section("Runs", k.runs), ...section("Remote sessions", k.remoteSessions));
  box.scrollIntoView();
}
function render() {
  const l2 = (x) => x.level !== "L1";
  for (const [id, list] of [["l2", tickets.filter(l2)], ["l1", tickets.filter((x) => !l2(x))]]) {
    $(id).replaceChildren(...(list.length ? list.slice().reverse().map((x) => el("tr", {}, el("td", { textContent: "#" + x.id }), el("td", { textContent: x.state }), el("td", { textContent: x.updatedAt || "" }), el("td", {}, btn("open", () => openTicket(x.id), "alt")))) : [el("tr", {}, el("td", { textContent: t("empty") }))]));
  }
  $("dev").replaceChildren(...devices.map((d) => el("tr", {}, el("td", { textContent: d.hostname || d.deviceId }), el("td", { textContent: d.ownerName || "—" }), el("td", { textContent: d.state }), el("td", { textContent: d.lastSeen || t("never") }), ...["apipa", "disk_low", "smart_bad", "spooler_stopped", "tuntrust_down"].map((k) => el("td", { className: d.watch && d.watch[k] ? "bad" : "mute", textContent: d.watch && d.watch[k] ? d.watch[k].at.slice(0, 16).replace("T", " ") : "—" })))));
}
async function load() {
  const [a, b] = await Promise.all([api("/api/desk/tickets"), api("/api/app/devices")]);
  if (!a.ok) return say($("out"), a);
  tickets = a.data.tickets; devices = b.ok ? b.data.devices : []; render();
}
if (s) { onLang(() => { render(); if (opened) openTicket(opened); }); $("reload").addEventListener("click", load); await load(); paint(); }
