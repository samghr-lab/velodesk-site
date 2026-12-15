import { boot, api, say, t, el, $, onLang, paint } from "/app/common.js";
const MODES = ["DISABLED", "GUIDE_ONLY", "APPROVAL_L2", "AUTO_L1", "PROACTIVE_AUTO"];
const s = await boot(["technician", "lead"]);
let data = null, entries = {};
function row(r) {
  const sel = el("select", { disabled: !data.canEdit }, el("option", { value: "", textContent: t("dflt") }),
    ...MODES.map((m) => el("option", { value: m, textContent: (r.allowed.includes(m) ? "" : "🔒 ") + t(m), disabled: !r.allowed.includes(m) })));
  sel.value = entries[r.key] || "";
  sel.addEventListener("change", () => { if (sel.value) entries[r.key] = sel.value; else delete entries[r.key]; });
  const tags = [];
  const locks = Object.entries(r.locked);
  if (locks.length) tags.push(el("span", { className: "tag lock", textContent: "🔒 " + t("locked") + ": " + [...new Set(locks.map(([, why]) => why))].join(", "), title: locks.map(([m, why]) => m + ": " + why).join("\n") }));
  if (r.group === "card") { tags.push(el("span", { className: "tag", textContent: "[" + r.scope + "] " + r.sensitivity })); if (!r.windowsProof) tags.push(el("span", { className: "tag lock", textContent: t("nowin") })); if (!r.ownerConfirmed) tags.push(el("span", { className: "tag", textContent: t("noowner") })); }
  return el("tr", {}, el("td", {}, el("div", { textContent: r.label }), ...tags), el("td", {}, sel));
}
function render() {
  if (!data) return;
  const q = $("q").value.trim().toLowerCase();
  for (const group of ["card", "type"]) $(group).replaceChildren(...data.rows.filter((r) => r.group === group && (!q || r.label.toLowerCase().includes(q))).map(row));
}
async function load() { const r = await api("/api/app/policy-catalog"); if (!r.ok) return say($("out"), r); data = r.data; entries = { ...data.matrix.entries }; $("save").hidden = !data.canEdit; render(); paint(); }
if (s) {
  onLang(render); $("q").addEventListener("input", render);
  await load();
  $("save").addEventListener("click", async () => {
    const r = await api("/api/policy", { method: "PUT", body: { revision: data.revision, matrix: { version: 1, default: data.matrix.default, entries } } });
    if (r.ok) await load();
    say($("out"), r);
  });
}
