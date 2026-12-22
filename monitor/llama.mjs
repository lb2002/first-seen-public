// Judge through a local llama-server (OpenAI-compatible). Same request shape as Forge LLM, so the engine is unchanged.
export function llamaChat(base = process.env.LLAMA_URL || 'http://127.0.0.1:8080', { timeoutMs = 180000, model = process.env.LLAMA_MODEL || null } = {}) {
  let toolsOk = true;
  return async function chat(req) {
    const body = { messages: req.messages, max_tokens: req.max_completion_tokens || 1200, temperature: 0 };
    if (model) body.model = model; // Ollama and other OpenAI-compatible servers need a model name
    if (toolsOk) Object.assign(body, { tools: req.tools, tool_choice: 'required' });
    else body.messages = [...req.messages.slice(0, -1), { role: 'user', content: `${req.messages.at(-1).content}\n\nAnswer with ONLY one JSON object with the fields of report_verdict: ${JSON.stringify(req.tools?.[0]?.function?.parameters?.properties ? Object.keys(req.tools[0].function.parameters.properties) : [])}.` }];
    const r = await fetch(`${base}/v1/chat/completions`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body), signal: AbortSignal.timeout(timeoutMs) });
    if (!r.ok) {
      const t = await r.text();
      if (toolsOk && r.status >= 400 && r.status < 500) { toolsOk = false; console.error('[llama] tools not supported, switching to JSON mode:', t.slice(0, 160)); return chat(req); }
      throw new Error(`llama-server HTTP ${r.status}: ${t.slice(0, 200)}`);
    }
    return r.json();
  };
}
