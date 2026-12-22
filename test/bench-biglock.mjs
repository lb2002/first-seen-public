// Manual benchmark (not in npm test): merge-check review of a big lockfile change, real registries, mock judge.
// node --import ./test/stubs/register.mjs test/bench-biglock.mjs /path/to/package-lock.json
import { state } from './stubs/state.mjs';
import { readFileSync } from 'node:fs';
state.chat = async () => ({ choices: [{ message: { role: 'assistant', tool_calls: [{ id: '1', type: 'function', function: { name: 'report_verdict', arguments: JSON.stringify({ verdict: 'benign', confidence: 0.9, category: 'none', trigger: 'none', evidence: [], iocs: [], injection_attempt_observed: false, summary: 'mock' }) } }] } }] });
const { reviewFiles, summarize } = await import('../src/forge/review.js');
const after = readFileSync(process.argv[2], 'utf8');
const queue = { pushed: 0, async push(ev) { this.pushed += Array.isArray(ev) ? ev.length : 1; } };
for (const run of ['cold', 'warm']) {
  const t = Date.now();
  const r = await reviewFiles([{ path: 'package-lock.json', before: '', after }], { queue, budgetMs: Number(process.env.BUDGET || 22000), ...(process.env.EGRESS ? { egressBudget: Number(process.env.EGRESS) } : {}) });
  const by = r.items.reduce((m, i) => (m[i.decision] = (m[i.decision] || 0) + 1, m), {});
  console.log(run, 'llm calls', state.calls.filter(c => c[0] === 'llm').length, `${Date.now() - t} ms`, r.items.length, 'items', JSON.stringify(by), 'queued', queue.pushed, 'egress', r.egress, 'decision', r.decision);
}
if (process.env.SHOW) console.log(summarize(await reviewFiles([{ path: 'package-lock.json', before: '', after }], { queue, budgetMs: Number(process.env.BUDGET || 22000) })).slice(0, 1200));
