// Test-only: the status the SERVER derives for a network repair (ipconfig step exit 0) with the given measured values.
// usage: node derive-network.mjs '{"before":{"dns":0,"gw":"answers","web":0},"after":{"dns":3,"gw":"answers","web":2}}'
import { SCHEMA_V4, DNS_NAMES, WEB_PROBES, assessResult4 } from "../../../../lib/fix/result-v4.mjs";
import { byId } from "../../../../lib/fix/catalog.mjs";
import fs from "node:fs";
const arg = process.argv[2]; const m = JSON.parse(fs.existsSync(arg) ? fs.readFileSync(arg, "utf8").replace(/^\uFEFF/, "") : arg);;
// a file path is accepted because Windows PowerShell 5.1 strips the double quotes of a JSON argument
 const b = m.before || {}, a = m.after || {};
const v = [];
if (a.dns != null) v.push({ check: "dns_resolve", before: b.dns ?? null, after: a.dns, total: DNS_NAMES.length });
if (a.gw != null) v.push({ check: "net_gateway", before: b.gw ?? null, after: a.gw });
if (a.web != null) v.push({ check: "net_web", before: b.web ?? null, after: a.web, total: WEB_PROBES });
const base = { schema: SCHEMA_V4, mode: "network", adminRun: true, command: byId.network.cmd, changesApplied: true, steps: [{ tool: "ipconfig", exitCode: 0 }], restorePoint: { status: "created", at: 1 }, services: [], verification: v, after: [] };
const first = assessResult4({ ...base, status: "failed" });
const r = assessResult4({ ...base, status: first.derived || "failed" });
console.log(JSON.stringify({ derived: r.derived, reasons: r.reasons, notes: r.notes, ok: r.ok }));
