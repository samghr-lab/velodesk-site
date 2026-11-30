/* Verifies a result file produced by the Endpoint Agent with the SERVER's own code (signature + contract assessment).
   node tools/verify-agent-result.mjs <result.json> <public-key.pem|enroll.json> [--rule block|log_override] [--expect-status <status>] [--require-restore-evidence]
   Exit 0 only when the signature verifies AND assessResult says ok (and the status matches --expect-status when given). Used by the Windows workflow; prints a one-line summary. */
import fs from "node:fs";
import { canonicalJson, verifyBytes } from "../lib/integrity/manifest.mjs";
import { assessResult } from "../lib/fix/result-v3.mjs";
import { assessResult4, SCHEMA_V4, unifyResult } from "../lib/fix/result-v4.mjs";
import { parseAgentPaste } from "../lib/fix/agent-result.mjs";
const [file, keyFile, ...rest] = process.argv.slice(2);
const opt = (n) => { const i = rest.indexOf(n); return i >= 0 ? rest[i + 1] : null; };
const die = (m) => { console.error("FAIL: " + m); process.exit(1); };
if (!file || !keyFile) die("usage: verify-agent-result.mjs <result.json> <pem|enroll.json>");
const raw = JSON.parse(fs.readFileSync(file, "utf8").replace(/^﻿/, ""));
let pem = fs.readFileSync(keyFile, "utf8"); if (pem.trim().startsWith("{")) pem = JSON.parse(pem).publicKeyPem;
const { sig, ...body } = raw;
if (typeof sig !== "string" || !verifyBytes(canonicalJson(body), sig, pem)) die("signature does not verify with the device public key");
if (fs.readFileSync(file, "utf8").replace(/^﻿/, "") !== canonicalJson(raw)) die("the file is not in canonical form");
const p = parseAgentPaste(JSON.stringify(raw)); if (!p.ok) die("paste parser refused: " + p.errors.join("; "));
const isV4 = raw.schema === SCHEMA_V4;
const a = isV4 ? assessResult4(raw, { rule: opt("--rule") || "block" }) : assessResult(raw, { rule: opt("--rule") || "block" }); if (!a.ok) die("assessment problems: " + a.problems.join(",") + " (status " + a.status + ")");
const expected = opt("--expect-status"), shown = isV4 ? a.status : a.status; // v3 statuses are the legacy vocabulary; v4 statuses are the unified one
if (expected && shown !== expected) die("status " + shown + " != expected " + expected);
if (rest.includes("--require-restore-evidence") && !["created", "failed", "skipped_throttled"].includes(raw.restorePoint.status)) die("no restore-point evidence");
const u = unifyResult(raw, { ok: true, deviceId: raw.deviceId, runId: raw.runId }, { rule: opt("--rule") || "block" }); // the signature was verified above, BEFORE any unification
console.log(`OK signature valid; mode=${raw.mode} schema=${raw.schema.split("/").pop()} originalStatus=${u.originalStatus} unifiedStatus=${u.unifiedStatus} proven=${u.proven} outcome=${isV4 ? "-" : raw.outcome} status=${isV4 ? a.status : u.unifiedStatus} restorePoint=${raw.restorePoint.status}${raw.restorePoint.override ? "(override)" : ""} services=${raw.services.map((s) => s.name + ":" + s.originalState + "->" + s.finalState).join(",") || "-"}`);
