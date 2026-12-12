/* LOCAL DEVELOPMENT / TEST store: same interface as cas-store.mjs (get, putIfNew, putIfMatch, deleteIfMatch, list), persisted as one JSON file per key.
   It is NOT a production store: it is SINGLE PROCESS only (an exclusive lock file with the owner's pid refuses a second live process), keys are hashed into file names
   (no path traversal is possible from a key), every write is temp-file + rename, and every operation runs through an in-process queue so compare-and-set is atomic inside the process.
   It does not touch lib/store/cas-store.mjs or the @netlify/blobs adapter. */
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

const fileOf = (dir, key) => path.join(dir, crypto.createHash("sha256").update(key).digest("hex") + ".json");
const alive = (pid) => { try { process.kill(pid, 0); return true; } catch (e) { return e.code === "EPERM"; } };

export function createFileStore(dir, { pid = process.pid } = {}) {
  if (typeof dir !== "string" || !dir || /\0/.test(dir)) throw new Error("a directory is required");
  dir = path.resolve(dir); fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const lock = path.join(dir, ".lock");
  try { fs.writeFileSync(lock, String(pid), { flag: "wx", mode: 0o600 }); }
  catch (e) {
    if (e.code !== "EEXIST") throw e;
    const other = Number(fs.readFileSync(lock, "utf8")); if (other && other !== pid && alive(other)) throw new Error("store_locked_by_pid_" + other);
    fs.writeFileSync(lock, String(pid), { mode: 0o600 });                                   // stale lock of a dead process
  }
  let q = Promise.resolve(), n = 0, closed = false;
  const run = (fn) => { const p = q.then(() => { if (closed) throw new Error("store_closed"); return fn(); }); q = p.catch(() => {}); return p; };
  const read = (key) => { try { const e = JSON.parse(fs.readFileSync(fileOf(dir, key), "utf8")); return e && e.key === key ? e : null; } catch { return null; } };
  const write = (key, value) => {
    const etag = "f" + Date.now().toString(36) + "-" + (++n) + "-" + crypto.randomBytes(4).toString("hex"), f = fileOf(dir, key), tmp = f + "." + crypto.randomBytes(4).toString("hex") + ".tmp";
    fs.writeFileSync(tmp, JSON.stringify({ key, value, etag }), { mode: 0o600 }); fs.renameSync(tmp, f); return etag;
  };
  return {
    get: (k) => run(() => { const e = read(k); return e ? { value: structuredClone(e.value), etag: e.etag } : null; }),
    putIfNew: (k, v) => run(() => { if (read(k)) return false; write(k, structuredClone(v)); return true; }),
    putIfMatch: (k, v, etag) => run(() => { const e = read(k); if (!e || e.etag !== etag) return false; write(k, structuredClone(v)); return true; }),
    deleteIfMatch: (k, etag) => run(() => { const e = read(k); if (!e || e.etag !== etag) return false; fs.unlinkSync(fileOf(dir, k)); return true; }),
    list: (prefix = "") => run(() => fs.readdirSync(dir).filter((f) => f.endsWith(".json")).map((f) => { try { return JSON.parse(fs.readFileSync(path.join(dir, f), "utf8")); } catch { return null; } })
      .filter((e) => e && typeof e.key === "string" && e.key.startsWith(prefix)).sort((a, b) => (a.key < b.key ? -1 : 1)).map((e) => ({ key: e.key, value: structuredClone(e.value), etag: e.etag }))),
    close: () => run(() => { closed = true; try { if (Number(fs.readFileSync(lock, "utf8")) === pid) fs.unlinkSync(lock); } catch { /* ignore */ } }).catch(() => {}),
  };
}
