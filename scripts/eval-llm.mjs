// Full-pipeline evaluation with a real judge.
//   Local (free, on the GPU box):  LLAMA_URL=http://127.0.0.1:8080 node scripts/eval-llm.mjs local [limit]
//   Deployed Forge app (Claude):    FS_URL=<webtrigger url> FS_KEY=<api key> node scripts/eval-llm.mjs forge [limit]
// Malicious samples are real npm malware versions from the Gatekeeper ledger (confirmed by OSV/GHSA), still downloadable.
// Every package is forced through the judge (forceJudge) so recall measures the model, not the routing.
import fs from 'node:fs';
import { scanPackage } from '../src/engine/scan.js';
import { llamaChat } from '../monitor/llama.mjs';
import { ledgerWorthy } from '../src/engine/verdict/gate.js';

const mode = process.argv[2] || 'local', limit = Number(process.argv[3] || 1e9);
const ts = JSON.parse(fs.readFileSync(process.env.TESTSET || 'test/testset.json'));
const mal = ts.malicious.filter(m => !/^0\.0\.0-stage$|^0\.0\.1-security$/.test(m.version)).slice(0, limit);
const ben = [...ts.benign, ...ts.recent].slice(0, limit);
// Live false positives that must never reach the ledger again (always run in full).
const regr = process.env.REGRESSION === '0' ? [] : JSON.parse(fs.readFileSync('test/regression-benign.json')).items;
const opts = { skipOsv: true, evalMode: true, forceJudge: true, ...(process.env.PROMPT ? { promptVersion: process.env.PROMPT } : {}) };
let one;
if (mode === 'local') { const chat = llamaChat(); one = it => scanPackage(it, { ...opts, chat, escalate: false }); }
else one = async it => { const r = await fetch(process.env.FS_URL, { method: 'POST', signal: AbortSignal.timeout(Number(process.env.TIMEOUT_MS || 90000)), headers: { 'content-type': 'application/json', 'x-first-seen-key': process.env.FS_KEY }, body: JSON.stringify({ op: 'scan', item: it, nocache: true, ...opts }) }); const t = await r.text(); try { return JSON.parse(t); } catch { return { decision: 'error', error: `HTTP ${r.status}: ${t.slice(0, 120)}` }; } };
// Per-item log so a long run can be inspected (and resumed) while it is going.
const logPath = `test/llm-run-${mode}${process.env.PROMPT ? '-' + process.env.PROMPT : ''}.jsonl`;
const done = new Map(fs.existsSync(logPath) && process.env.RESUME ? fs.readFileSync(logPath, 'utf8').trim().split('\n').filter(Boolean).map(l => JSON.parse(l)).filter(x => x.r.decision !== 'error').map(x => [x.key, x.r]) : []);
const inner = one; one = async it => { const key = `${it.ecosystem || 'npm'}:${it.name}@${it.version}`; if (done.has(key)) return done.get(key); const t = Date.now(); let r; for (let a = 0; a < 4; a++) { r = await inner(it).catch(e => ({ decision: 'error', error: String(e) })); if (!r?.decision) r = { decision: 'error', error: `HTTP ${r?.status} ${r?.error || ''}`.trim() }; if (r.decision !== 'error' || /version not found|unsupported/.test(r.error)) break; await new Promise(res => setTimeout(res, 5000 * (a + 1))); } fs.appendFileSync(logPath, JSON.stringify({ key, ms: Date.now() - t, r }) + '\n'); return r; };
async function pool(items, n, fn) { const out = []; let i = 0; await Promise.all(Array.from({ length: n }, async () => { while (i < items.length) { const k = i++; out[k] = await fn(items[k]).catch(e => ({ decision: 'error', error: String(e) })); if (k % 10 === 0) process.stderr.write(`${k}/${items.length}\n`); } })); return out; }
const conc = mode === 'local' ? 2 : Number(process.env.CONC || 3);
const t0 = Date.now();
const rm = await pool(mal, conc, one), rb = await pool(ben, conc, one), rr = await pool(regr, conc, one);
const ok = rs => rs.filter(r => r.decision !== 'error');
const flagged = rs => ok(rs).filter(r => r.decision !== 'pass');
const blocked = rs => ok(rs).filter(r => r.decision === 'block');
const report = {
  at: new Date().toISOString(), mode, minutes: Math.round((Date.now() - t0) / 6e4),
  malicious: { n: rm.length, errors: rm.length - ok(rm).length, flagged: flagged(rm).length, blocked: blocked(rm).length, recall: +(flagged(rm).length / Math.max(1, ok(rm).length)).toFixed(3) },
  benign: { n: rb.length, errors: rb.length - ok(rb).length, flagged: flagged(rb).length, blocked: blocked(rb).length, fpr: +(flagged(rb).length / Math.max(1, ok(rb).length)).toFixed(3) },
  regression: { n: rr.length, errors: rr.length - ok(rr).length, blocked: blocked(rr).length, ledger: ok(rr).filter(r => ledgerWorthy(r)).length, names: ok(rr).filter(r => ledgerWorthy(r)).map(r => `${r.ecosystem}:${r.name}@${r.version}`) },
  ledger: { malicious: ok(rm).filter(r => ledgerWorthy(r)).length, benign: ok(rb).filter(r => ledgerWorthy(r)).length },
  citationProblems: [...rm, ...rb, ...rr].filter(r => r.verdict?.problems?.length).length,
};
console.log(JSON.stringify(report, null, 1));
console.log('benign flagged:', flagged(rb).map(r => `${r.ecosystem}:${r.name}@${r.version} ${r.decision} ${r.headline}`).join('\n  '));
console.log('malware missed (sample):', ok(rm).filter(r => r.decision === 'pass').slice(0, 15).map(r => `${r.name}@${r.version}`).join(', '));
fs.writeFileSync(`test/llm-report-${mode}${process.env.PROMPT ? '-' + process.env.PROMPT : ''}.json`, JSON.stringify({ report, rm, rb, rr }, null, 1));
