import { boot, api, say, t, el, $, paint } from "/app/common.js";
const s = await boot(["lead"]);
if (s) {
  const r = await api("/api/app/permissions"); if (!r.ok) say($("out"), r);
  else {
    const d = r.data, td = (v) => el("td", { textContent: v ?? "" });
    $("people").replaceChildren(...d.people.map((p) => el("tr", {}, td(p.name), td(p.role), td(p.account ? p.account.login + " · " + p.account.state : "—"))));
    const rows = Object.entries(d.policy.entries); $("policy").replaceChildren(...(rows.length ? rows : [["—", t("dflt")]]).map(([k, m]) => el("tr", {}, td(k), td(t(m) === m ? m : t(m)))));
    $("audit").replaceChildren(...d.audit.map((a) => el("tr", {}, td(new Date(a.ts).toISOString().slice(0, 16).replace("T", " ")), td(a.type + (a.fixId ? " · " + a.fixId : "") + (a.ticketId ? " · #" + a.ticketId : "")), td(a.actor || ""))));
    paint();
  }
}
