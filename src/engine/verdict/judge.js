// The judge: Claude via Forge LLM in production; any chat function with the same shape in tests.
import { messages, VERDICT_TOOL, PROMPT_VERSION } from './prompt.js';
import { validateVerdict } from './validate.js';

export const FAST_MODEL = 'claude-haiku-5-5';
export const STRONG_MODEL = 'claude-sonnet-5-5';

function parseToolCall(resp) {
  const msg = resp?.choices?.[0]?.message;
  const call = msg?.tool_calls?.find(c => c.function?.name === 'report_verdict');
  if (call) { const a = call.function.arguments; return typeof a === 'string' ? JSON.parse(a) : a; }
  const text = Array.isArray(msg?.content) ? msg.content.map(p => p.text || '').join('') : msg?.content || '';
  const m = /\{[\s\S]*\}/.exec(text);
  return m ? JSON.parse(m[0]) : null;
}

/** Forge LLM's content filter sometimes refuses real malware text ("prompt disallowed: Illegal Activity"). The retry
 *  masks the indicators (URLs, IPs, mail addresses, tokens, long encoded blobs): the code's shape stays for the verdict. */
export function maskBundle(bundle) {
  const mask = l => l.replace(/\b(?:https?|wss?|ftp):\/\/[^\s'"`)]+/gi, '<url>').replace(/\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b/g, '<ip>')
    .replace(/[\w.+-]+@[\w-]+\.[\w.-]+/g, '<email>').replace(/\b\d{8,12}:[\w-]{30,}\b/g, '<bot-token>')
    .replace(/[A-Za-z0-9+/=_-]{60,}/g, m => `<encoded ${m.length} chars>`);
  return { ...bundle, header: [...bundle.header.map(mask), 'note: URLs, IPs, addresses and long encoded strings are masked in this view'], excerpts: bundle.excerpts.map(e => ({ ...e, lines: e.lines.map(mask) })) };
}

/** chat: async ({model, messages, tools, tool_choice, max_completion_tokens}) => LlmResponse */
export async function judge(bundle, chat, { model = FAST_MODEL, promptVersion = PROMPT_VERSION, system } = {}) {
  const ask = b => chat({ model, messages: messages(b, promptVersion, system), tools: [VERDICT_TOOL], tool_choice: { type: 'function', function: { name: 'report_verdict' } }, max_completion_tokens: 1200 });
  let resp, masked = false;
  try { resp = await ask(bundle); }
  catch (e) {
    if (!/disallowed|content (?:filter|policy)|safety/i.test(String(e?.message || e))) throw e;
    bundle = maskBundle(bundle); masked = true;
    resp = await ask(bundle);
  }
  let raw;
  try { raw = parseToolCall(resp); } catch { raw = null; }
  const v = validateVerdict(raw, bundle);
  return { ...v, model, promptVersion, usage: resp?.usage || null, ...(masked ? { masked: true } : {}) };
}
