// Static Hugging Face check (no LLM): known malicious pickle models vs the most downloaded PyTorch models.
//   NODE_USE_ENV_PROXY=1 node scripts/eval-hf.mjs
import fs from 'node:fs';
import { scanPackage } from '../src/engine/scan.js';
const MAL = ['star23/baller13', 'star23/baller8', 'drhyrum/bert-tiny-torch-vuln', 'ykilcher/totally-harmless-model', 'mcpotato/42-eicar-street', 'MustEr/gpt2-elite'];
// benign: most downloaded PyTorch checkpoints, GGUF quantizations (chat templates, header parse) and chat models
// (tokenizer_config.json / chat_template.jinja); GGUF=0 skips the GGUF part (~8 MB of range reads per repo)
const ids = async q => (await (await fetch(`https://huggingface.co/api/models?${q}`)).json()).map(m => m.id);
const BEN = [...new Set([...await ids('sort=downloads&limit=60&filter=pytorch'),
  ...(process.env.GGUF === '0' ? [] : await ids('sort=downloads&limit=40&filter=gguf')),
  ...await ids('sort=downloads&limit=40&filter=text-generation&filter=safetensors')])].filter(id => !MAL.includes(id));
const row = async (name, label) => {
  const t = Date.now();
  const r = await scanPackage({ ecosystem: 'huggingface', name }, { skipOsv: true, evalMode: true }).catch(e => ({ decision: 'error', error: String(e) }));
  const strong = (r.staticRules || []).some(x => ['pickle_dangerous_import', 'template_agent_exec', 'gguf_embedded_executable'].includes(x));
  return { name, label, decision: r.decision, strong, rules: r.staticRules, score: r.triageScore, ms: Date.now() - t, error: r.error };
};
const out = [];
for (const n of MAL) out.push(await row(n, 'malicious'));
for (let i = 0; i < BEN.length; i += 4) out.push(...await Promise.all(BEN.slice(i, i + 4).map(n => row(n, 'benign'))));
const ok = out.filter(r => r.decision !== 'error');
const m = ok.filter(r => r.label === 'malicious'), b = ok.filter(r => r.label === 'benign');
const summary = { malicious: m.length, detected: m.filter(r => r.strong).length, benign: b.length, falseStrong: b.filter(r => r.strong).length, benignWarned: b.filter(r => r.decision !== 'pass').length, errors: out.length - ok.length };
console.log(JSON.stringify(summary), '\n', out.map(r => `${r.label[0]} ${r.name} ${r.decision} strong=${r.strong} score=${r.score} ${r.ms}ms ${r.error || (r.rules || []).join(',')}`).join('\n '));
fs.writeFileSync('test/hf-report.json', JSON.stringify({ at: new Date().toISOString(), summary, out }, null, 1));
