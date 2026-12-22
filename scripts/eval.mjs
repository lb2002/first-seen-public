// Triage evaluation (no LLM): does the cheap stage route malware to the judge, and how often does it route benign code?
import fs from 'node:fs';
import { scanPackage } from '../src/engine/scan.js';
const ts = JSON.parse(fs.readFileSync('test/testset.json'));
ts.malicious = ts.malicious.filter(m => !/^0\.0\.0-stage$|^0\.0\.1-security$/.test(m.version));
const limit = Number(process.argv[2] || 1e9);
async function pool(items, n, fn) { const out = []; let i = 0; await Promise.all(Array.from({ length: n }, async () => { while (i < items.length) { const k = i++; out[k] = await fn(items[k]).catch(e => ({ decision: 'error', error: String(e) })); } })); return out; }
const run = async (items) => pool(items.slice(0, limit), 8, it => scanPackage(it, { skipOsv: true, evalMode: true }));
const summarize = (label, rs) => {
  const ok = rs.filter(r => r.decision !== 'error');
  const routed = ok.filter(r => (r.triageScore ?? 0) >= 4 || r.signals?.some(s => /nobody can read|update adds|not on the public/.test(s)));
  const warnNoLLM = ok.filter(r => r.decision !== 'pass');
  console.log(`${label}: n=${rs.length} errors=${rs.length - ok.length} routed_to_judge=${routed.length} (${(100 * routed.length / Math.max(1, ok.length)).toFixed(0)}%) heuristic_warn_or_block=${warnNoLLM.length}`);
  return { n: rs.length, errors: rs.length - ok.length, routed: routed.length, heuristic: warnNoLLM.length };
};
const mal = await run(ts.malicious); const ben = await run(ts.benign); const mcp = await run(ts.recent);
const report = { at: new Date().toISOString(), malicious: summarize('malicious', mal), benign: summarize('benign', ben), mcp: summarize('mcp servers', mcp) };
const missed = mal.map((r, i) => [ts.malicious[i], r]).filter(([, r]) => r.decision !== 'error' && (r.triageScore ?? 0) < 4 && !r.signals?.some(s => /nobody can read|update adds/.test(s)));
console.log('missed by triage (sample):', missed.slice(0, 12).map(([t, r]) => `${t.name}@${t.version} score=${r.triageScore} rules=${(r.staticRules || []).join(',')}`));
const benRouted = ben.map((r, i) => [ts.benign[i], r]).filter(([, r]) => (r.triageScore ?? 0) >= 4);
console.log('benign routed:', benRouted.map(([t, r]) => `${t.name} ${r.triageScore} ${(r.staticRules || []).join(',')}`).join(' | '));
fs.writeFileSync('test/triage-report.json', JSON.stringify({ report, mal, ben, mcp }, null, 1));
