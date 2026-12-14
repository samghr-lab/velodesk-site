/* Read-only probe requests (owner order P3b). The server asks a device for FIXED probe ids (never a command); the device answers with facts, authenticated by device-auth on the
   transport (device-http). One live request per ticket, bound to company + device, answered once, with a short life. Facts are filtered by lib/business/probe-contract.mjs.
   What it does not prove: a compromised device can lie about ITSELF; it cannot speak for another device and cannot turn a fact into a command. */
import crypto from "node:crypto";
import { scopedStore } from "../store/tenant-store.mjs";
import { PROBE_IDS, sanitizeProbeFacts } from "../business/probe-contract.mjs";
export const PROBE_TTL_MS = 10 * 60_000;
const REQ = /^pq_[0-9a-f]{32}$/, DEV = /^dv_[0-9a-f]{32}$/;
export function createProbeService({ store, now = () => Date.now(), ttlMs = PROBE_TTL_MS, audit = () => {}, onFacts = null } = {}) {
  if (!store) throw new Error("store required");
  const scoped = (t) => { try { return scopedStore(store, t); } catch { return null; } };
  const ev = (type, d) => { try { audit({ type, ts: now(), ...d }); } catch { /* never changes a decision */ } };
  const no = (reason) => ({ ok: false, reason });
  async function finish(s, key, patch) { for (let i = 0; i < 10; i++) { const e = await s.get(key); if (!e || e.value.state !== "open") return null; const v = { ...e.value, ...patch }; if (await s.putIfMatch(key, v, e.etag)) return v; } return null; }
  let listener = onFacts;
  return {
    setListener(fn) { listener = fn; },
    async request({ tenantId, ticketId, deviceId, probes }) {
      const s = scoped(tenantId), ids = [...new Set(Array.isArray(probes) ? probes : [])].filter((p) => PROBE_IDS.includes(p));
      if (!s || !Number.isInteger(ticketId) || !DEV.test(deviceId || "") || !ids.length) return no("bad_request");
      const requestId = "pq_" + crypto.randomBytes(16).toString("hex");
      if (!(await s.putIfNew("probe/" + deviceId + "/" + requestId, { requestId, tenantId, ticketId, deviceId, probes: ids, state: "open", createdAt: now(), expiresAt: now() + ttlMs }))) return no("unavailable");
      ev("probe_requested", { tenantId, ticketId, deviceId, probes: ids.join(",") });
      return { ok: true, requestId, probes: ids };
    },
    async claim({ device }) {
      const s = scoped(device.tenantId); if (!s) return no("unavailable");
      const open = (await s.list("probe/" + device.deviceId + "/")).map((e) => e.value).filter((r) => r.state === "open" && now() < r.expiresAt).sort((a, b) => a.createdAt - b.createdAt)[0];
      return { ok: true, request: open ? { requestId: open.requestId, probes: open.probes, expiresAt: new Date(open.expiresAt).toISOString() } : null };
    },
    async submit({ device, requestId, facts }) {
      const s = scoped(device.tenantId); if (!s || !REQ.test(requestId || "")) return no("bad_request");
      const key = "probe/" + device.deviceId + "/" + requestId, e = await s.get(key);
      if (!e || e.value.state !== "open") return no("unknown_request"); // another device's request looks the same as none
      if (now() >= e.value.expiresAt) return no("expired");
      const clean = sanitizeProbeFacts(e.value.probes, facts);
      const done = await finish(s, key, { state: "answered", facts: clean, answeredAt: now() }); if (!done) return no("unknown_request");
      ev("probe_answered", { tenantId: done.tenantId, ticketId: done.ticketId, deviceId: done.deviceId, facts: Object.keys(clean).join(",") });
      if (listener) { try { await listener({ tenantId: done.tenantId, ticketId: done.ticketId, deviceId: done.deviceId, probes: done.probes, facts: clean }); } catch { ev("probe_listener_failed", { tenantId: done.tenantId, ticketId: done.ticketId }); } }
      return { ok: true };
    },
    /* unanswered requests expire; the caller escalates their tickets */
    async sweep(tenantId) {
      const s = scoped(tenantId); if (!s) return { ok: false, expired: [] }; const expired = [];
      for (const e of await s.list("probe/")) if (e.value.state === "open" && now() >= e.value.expiresAt) { const v = await finish(s, e.key, { state: "expired" }); if (v) expired.push({ tenantId, ticketId: v.ticketId, deviceId: v.deviceId }); }
      return { ok: true, expired };
    },
    /* proactive watcher reports: stored and audited for the company's IT; they start NOTHING */
    async watchReport({ device, findings }) {
      const s = scoped(device.tenantId); if (!s || !Array.isArray(findings) || findings.length > 20) return no("bad_request");
      const KINDS = ["apipa", "disk_low", "smart_bad", "spooler_stopped", "tuntrust_down", "apipa_self_heal"];
      const clean = findings.filter((f) => f && KINDS.includes(f.kind)).map((f) => ({ kind: f.kind, at: typeof f.at === "string" && !Number.isNaN(Date.parse(f.at)) ? new Date(Date.parse(f.at)).toISOString() : null, result: ["detected", "healed", "not_healed"].includes(f.result) ? f.result : "detected" }));
      if (!clean.length) return { ok: true, stored: 0 };
      const key = "watch/" + device.deviceId;
      for (let i = 0; i < 10; i++) { const e = await s.get(key), items = [...(e ? e.value.items : []), ...clean.map((c) => ({ ...c, receivedAt: now() }))].slice(-100); if (e ? await s.putIfMatch(key, { deviceId: device.deviceId, items }, e.etag) : await s.putIfNew(key, { deviceId: device.deviceId, items })) { ev("watch_report", { tenantId: device.tenantId, deviceId: device.deviceId, kinds: clean.map((c) => c.kind).join(",") }); return { ok: true, stored: clean.length }; } }
      return no("unavailable");
    },
    async watchItems(tenantId) { const s = scoped(tenantId); return s ? (await s.list("watch/")).map((e) => e.value) : []; },
  };
}
