/* S4: mandatory redaction BEFORE any text leaves for an AI provider. Pattern-based (emails, IPs, MACs, UNC paths, user profile paths, SIDs, GUIDs, phone numbers, secrets, long tokens, internal hostnames)
   plus caller-supplied KNOWN TERMS (the person's name, the device hostname, the company name). It cannot recognise an arbitrary free-text name or address nobody told it about: that is a stated limit.
   Fail closed: any error, oversize input or residue after redaction returns { ok:false } and the caller must NOT call the AI. */
const MAX_IN = 8000;
const PW_WORD = "((?:password|passwd|pwd|passphrase|كلم[ةه]\\s*(?:ال)?(?:سر|مرور)|باسو?و?رد|المودباس|الرقم\\s+السري|mot\\s*de\\s*passe|motdepasse|modpass|\\bmdp|\\bPIN\\b)(?:\\s*(?:متاعي|تاعي|ta3i|mte3i|mta3i|الخاصة?\\s+بي))?)";
const RULES = [
  ["jwt", /\beyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]{5,}\b/g, "[TOKEN]"],
  /* P3a: the same in English "is", Arabic, French and Arabizi. A connector ("is", "هي", "est", ":", "=") or a value carrying a digit/symbol is needed, so "كلمة السر منتهية" stays readable.
     A password made of letters only, with no connector, is NOT recognised: a stated limit. */
  ["secret", new RegExp(PW_WORD + "(\\s*(?:(?:هي|هو|[:=]|\\bis\\b|\\best\\b)\\s*)+)(?![\\[:=\\s])\\S+", "giu"), "$1 [SECRET]"],
  ["secret", new RegExp(PW_WORD + "(\\s+)(?!\\[|(?:ta3i|mte3i|mta3i)(?!\\S))(?=\\S*[0-9@#$!*])\\S+", "giu"), "$1 [SECRET]"],
  ["secret", /\b(password|passwd|pwd|passphrase|secret|token|api[_-]?key|apikey|bearer|authorization)\b(\s*[:=]\s*|\s+)(?!\[)\S+/gi, "$1=[SECRET]"],
  ["email", /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, "[EMAIL]"],
  ["unc", /\\\\[^\s\\]+(?:\\[^\s\\]*)*/g, "[UNC]"],
  ["userpath", /\b([A-Za-z]:\\Users\\)[^\\\s"'\[]+/gi, "$1[USER]"],
  ["sid", /\bS-1-\d+(?:-\d+){2,}\b/g, "[SID]"],
  ["guid", /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, "[ID]"],
  ["mac", /\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b/gi, "[MAC]"],
  ["ipv4", /\b(?:\d{1,3}\.){3}\d{1,3}\b/g, "[IP]"],
  ["ipv6", /\b(?:[0-9a-f]{1,4}:){3,7}[0-9a-f]{1,4}\b/gi, "[IP]"],
  ["host", /\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:local|lan|corp|internal|intra|home)\b/gi, "[HOST]"],
  ["phone", /(?<![\w.])(?:\+\d[\d ()-]{7,16}\d|\d{2,4}[ -]\d{2,4}[ -]\d{2,4}(?:[ -]\d{2,4})?)(?![\w.])/g, "[PHONE]"],
  ["token", /\b[A-Za-z0-9_-]{32,}\b/g, "[TOKEN]"],
];
const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const termRe = (terms) => (Array.isArray(terms) ? terms : []).map((t) => String(t || "").trim()).filter((t) => t.length >= 3).sort((a, b) => b.length - a.length).map((t) => new RegExp("(?<![\\p{L}\\p{N}])" + esc(t) + "(?![\\p{L}\\p{N}])", "giu"));
const hits = (re, s) => { re.lastIndex = 0; const n = (s.match(re) || []).length; re.lastIndex = 0; return n; };
export function redact(text, { knownTerms = [] } = {}) {
  try {
    if (typeof text !== "string") return { ok: false, reason: "not_text" }; if (text.length > MAX_IN) return { ok: false, reason: "too_long" };
    const counts = {}, terms = termRe(knownTerms); let out = text.normalize("NFKC");
    for (const [name, re, rep] of RULES) { const n = hits(re, out); if (n) { counts[name] = (counts[name] || 0) + n; out = out.replace(re, rep); } }
    for (const re of terms) { const n = hits(re, out); if (n) { counts.known = (counts.known || 0) + n; out = out.replace(re, "[NAME]"); } }
    // residue check: a second pass must find nothing (placeholders contain no digits/@/\\ so they never re-match)
    for (const re of terms) if (hits(re, out)) return { ok: false, reason: "residue_known_term" };
    for (const [name, re] of RULES) if (name !== "secret" && hits(re, out)) return { ok: false, reason: "residue_" + name };
    if (/\b(?:password|passwd|pwd|secret|token|bearer)\b\s*[:=]\s*(?!\[SECRET\])\S/i.test(out)) return { ok: false, reason: "residue_secret" };
    return { ok: true, text: out, counts, changed: Object.keys(counts).length > 0 };
  } catch { return { ok: false, reason: "redactor_error" }; }
}
