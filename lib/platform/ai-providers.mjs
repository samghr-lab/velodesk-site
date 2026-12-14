/* Network adapters for the hybrid AI (lib/business/ai-hybrid.mjs). Keys come from the environment only and are never logged. `fetchImpl` is injectable so tests never touch the network.
   DEMO_FREE_AI: GEMINI_API_KEY (free tier). ENTERPRISE_PAID_AI: a separate paid key, never the demo one; code cannot verify that a Gemini key is billed, so the owner must attest it.
   Vertex AI is not built in: pass your own provider object { name, paid: true, generate }. */
import { AI_MODES, createAiAdapter } from "../business/ai-hybrid.mjs";
const parse = (t) => JSON.parse(String(t || "").trim().replace(/^```(?:json)?\s*/i, "").replace(/```\s*$/, ""));
const b64 = (bytes) => Buffer.from(bytes).toString("base64");
async function post(fetchImpl, url, headers, body) {
  const r = await fetchImpl(url, { method: "POST", signal: AbortSignal.timeout(12_000), headers: { "content-type": "application/json", ...headers }, body: JSON.stringify(body) });
  if (!r.ok) throw new Error("ai_http_" + r.status);
  return r.json();
}
export function geminiProvider({ apiKey, model, paid = false, fetchImpl = globalThis.fetch } = {}) {
  if (!apiKey || !model) throw new Error("apiKey and model are required");
  return { name: "gemini:" + model, paid: paid === true, async generate({ prompt, image }) {
    const parts = [{ text: prompt }, ...(image ? [{ inline_data: { mime_type: image.mime, data: b64(image.bytes) } }] : [])];
    const d = await post(fetchImpl, `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`, { "x-goog-api-key": apiKey }, { contents: [{ parts }], generationConfig: { responseMimeType: "application/json" } });
    return parse((d.candidates?.[0]?.content?.parts || []).filter((p) => !p.thought).map((p) => p.text || "").join(""));
  } };
}
export function anthropicProvider({ apiKey, model, fetchImpl = globalThis.fetch } = {}) {
  if (!apiKey || !model) throw new Error("apiKey and model are required");
  return { name: "claude:" + model, paid: true, async generate({ prompt, image }) {
    const content = [...(image ? [{ type: "image", source: { type: "base64", media_type: image.mime, data: b64(image.bytes) } }] : []), { type: "text", text: prompt }];
    const d = await post(fetchImpl, "https://api.anthropic.com/v1/messages", { "x-api-key": apiKey, "anthropic-version": "2023-06-01" }, { model, max_tokens: 1024, messages: [{ role: "user", content }] });
    return parse((d.content || []).filter((c) => c.type === "text").map((c) => c.text).join(""));
  } };
}
/* OpenAI Responses API. store:false asks the API not to keep the response object; it is not a zero-retention guarantee (that is an account agreement). */
export function openaiProvider({ apiKey, model, fetchImpl = globalThis.fetch } = {}) {
  if (!apiKey || !model) throw new Error("apiKey and model are required");
  return { name: "openai:" + model, paid: true, async generate({ prompt, image }) {
    const content = [{ type: "input_text", text: prompt }, ...(image ? [{ type: "input_image", image_url: `data:${image.mime};base64,${b64(image.bytes)}` }] : [])];
    const d = await post(fetchImpl, "https://api.openai.com/v1/responses", { authorization: "Bearer " + apiKey }, { model, input: [{ role: "user", content }], text: { format: { type: "json_object" } }, max_output_tokens: 2048, store: false });
    return parse((d.output || []).filter((o) => o.type === "message").flatMap((o) => o.content || []).filter((c) => c.type === "output_text").map((c) => c.text).join(""));
  } };
}
/* defaults only; every one is overridable from the environment or the owner's AI settings */
export const DEFAULT_MODELS = Object.freeze({ gemini: "gemini-3.8-flash", anthropic: "claude-sonnet-5-5", openai: "gpt-6-luna" });
export const PROVIDER_KINDS = Object.freeze(["gemini", "anthropic", "openai"]);
export function providerFor(kind, { apiKey, model, paid = false, fetchImpl } = {}) {
  const m = model || DEFAULT_MODELS[kind], f = fetchImpl ? { fetchImpl } : {};
  if (kind === "gemini") return geminiProvider({ apiKey, model: m, paid, ...f });
  if (kind === "anthropic") return anthropicProvider({ apiKey, model: m, ...f });
  if (kind === "openai") return openaiProvider({ apiKey, model: m, ...f });
  throw new Error("unknown provider");
}
export function adapterFromEnv(env = process.env, { fetchImpl, knownTerms, audit } = {}) {
  const mode = env.VD_AI_MODE;
  if (mode === AI_MODES.DEMO) return createAiAdapter({ mode, knownTerms, audit, acknowledgeUnpaidTerms: env.VD_AI_DEMO_ACK === "yes", provider: geminiProvider({ apiKey: env.GEMINI_API_KEY, model: env.GEMINI_MODEL || DEFAULT_MODELS.gemini, paid: false, fetchImpl }) });
  if (mode === AI_MODES.ENTERPRISE) {
    const kind = env.VD_AI_ENTERPRISE_PROVIDER;
    if (kind === "anthropic") return createAiAdapter({ mode, knownTerms, audit, provider: anthropicProvider({ apiKey: env.ANTHROPIC_API_KEY, model: env.VD_AI_MODEL, fetchImpl }) });
    if (kind === "openai") return createAiAdapter({ mode, knownTerms, audit, provider: openaiProvider({ apiKey: env.OPENAI_API_KEY, model: env.VD_AI_MODEL || env.OPENAI_MODEL || DEFAULT_MODELS.openai, fetchImpl }) });
    if (kind === "gemini-paid") { if (env.VD_AI_PAID_ATTESTED !== "yes") throw new Error("refused: set VD_AI_PAID_ATTESTED=yes only when the key belongs to a billed project"); return createAiAdapter({ mode, knownTerms, audit, provider: geminiProvider({ apiKey: env.VD_GEMINI_PAID_API_KEY, model: env.VD_AI_MODEL, paid: true, fetchImpl }) }); }
    throw new Error("refused: VD_AI_ENTERPRISE_PROVIDER must be anthropic, openai or gemini-paid");
  }
  return null; // no AI: rules only
}
