/* Read-only probes (owner order P3b): the ONLY facts a device may report, and what they are allowed to prove. Data and pure functions; shared track; no imports.
   A probe has an id and a fixed set of fact keys with a type. Anything else a device sends is dropped. Facts are the names the triage trees already test in `when`.
   "Unknown" is expressed by OMITTING the key, never by guessing false. The PowerShell side (agent/enterprise/VeloDesk-Probes.ps1) emits exactly these keys; a test keeps them in step. */
const bool = (v) => typeof v === "boolean";
const oneOf = (...xs) => (v) => xs.includes(v);
const int = (lo, hi) => (v) => Number.isInteger(v) && v >= lo && v <= hi;
const probe = (facts) => Object.freeze(facts);
export const PROBES = Object.freeze({
  ip_apipa: probe({ ip_apipa: bool }),
  dhcp_client: probe({ dhcp_client: oneOf("running", "stopped", "disabled") }),
  name_resolution: probe({ ip_ok_name_fail: bool }),
  wlan_service: probe({ wlan_service: oneOf("running", "stopped", "disabled") }),
  proxy_manual: probe({ proxy_manual: bool }),
  hosts_polluted: probe({ hosts_polluted: bool }),
  spooler_status: probe({ spooler: oneOf("running", "stopped"), spooler_start_type: oneOf("automatic", "manual", "disabled"), scope: oneOf("device", "server"), queue_jobs: int(0, 100000) }),
  stuck_job: probe({ one_stuck_job: bool }),
  outlook_work_offline: probe({ work_offline: bool }),
  outlook_process: probe({ stuck_outlook_process: bool }),
  onedrive_status: probe({ sync_client_running: bool }),
  disk_free: probe({ disk_full: bool, disk_free_percent: int(0, 100) }),
  smart_health: probe({ smart: oneOf("ok", "bad") }),
  pending_reboot: probe({ pending_reboot: bool, uptime_days_high: bool }),
  clock_skew: probe({ clock_skew: bool, clock_skew_over_policy: bool }),
  wu_service: probe({ wu_services_stuck: bool }),
  tuntrust_middleware: probe({ tuntrust_middleware_down: bool }),
  teamviewer_client_id: probe({ teamviewer_client_id: (v) => typeof v === "string" && /^[0-9]{6,12}$/.test(v) }), // for the engineer's remote session; NOT a tree fact
});
export const PROBE_IDS = Object.freeze(Object.keys(PROBES));
const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
export const probeIdsOf = (keys) => PROBE_IDS.filter((id) => keys.some((k) => own(PROBES[id], k)));
/* keeps only keys of the REQUESTED probes with a well-typed value */
export function sanitizeProbeFacts(probeIds, raw) {
  const out = {}; if (!raw || typeof raw !== "object" || Array.isArray(raw)) return out;
  for (const id of Array.isArray(probeIds) ? probeIds : []) { if (!own(PROBES, id)) continue; for (const [k, ok] of Object.entries(PROBES[id])) if (own(raw, k) && ok(raw[k])) out[k] = raw[k]; }
  return out;
}
/* which probes could prove a leaf reachable from (tree, entry), following referrals (bounded) */
export function probesForRoute(trees, tree, entry, depth = 0) {
  const t = trees && own(trees, tree) ? trees[tree] : null; if (!t || depth > 3) return [];
  const keys = new Set(), ids = new Set();
  for (const leaf of t.leaves) {
    if (!(leaf.entries === "*" || !leaf.entries || leaf.entries.includes(entry))) continue;
    for (const k of Object.keys(leaf.when || {})) keys.add(k);
    if (leaf.to) for (const id of probesForRoute(trees, leaf.to, leaf.entry || entry, depth + 1)) ids.add(id);
  }
  for (const id of probeIdsOf([...keys])) ids.add(id);
  return PROBE_IDS.filter((id) => ids.has(id));
}
/* Is the decision for (tree, entry) PROVEN by the device's own readings? Only probe facts are given to the engine, so a matched leaf's conditions are all objective;
   a leaf with no condition at all proves nothing. -> the engine decision, or null */
export function provenDecision({ trees, decide, tree, entry, probeFacts }) {
  if (!trees || !own(trees, tree) || typeof decide !== "function" || !probeFacts || !Object.keys(probeFacts).length) return null;
  const d = decide({ entry: tree, symptom: entry, facts: { ...probeFacts } }, trees);
  if (!d || d.source !== "leaf" || d.reason || d.cls === "E") return null;
  const leaf = trees[d.tree]?.leaves.find((l) => l.id === d.leaf);
  return leaf && leaf.when && Object.keys(leaf.when).length ? d : null;
}
