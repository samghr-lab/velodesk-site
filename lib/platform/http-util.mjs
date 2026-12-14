/* Shared by the P3b pure handlers ({method,path,headers,body(string),ip} -> {status,headers,body}). Identity is always INJECTED: authorize(req) -> {ok, tenantId, actor, personId}. */
export const HEADERS = Object.freeze({ "content-type": "application/json; charset=utf-8", "cache-control": "no-store", "x-content-type-options": "nosniff", "referrer-policy": "no-referrer" });
export const json = (status, body) => ({ status, headers: HEADERS, body: JSON.stringify(body) });
export const isPlain = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
export const parseBody = (body) => { try { const b = body ? JSON.parse(body) : {}; return isPlain(b) ? b : null; } catch { return null; } };
export const routeOf = (path) => String(path || "").split("?")[0].replace(/\/+$/, "");
export async function authorized(authorize, req) { try { const a = await authorize(req); return a && a.ok === true && typeof a.tenantId === "string" && typeof a.personId === "string" ? a : null; } catch { return null; } }
export const STAFF = Object.freeze(["l2_engineer", "it_approver"]);
