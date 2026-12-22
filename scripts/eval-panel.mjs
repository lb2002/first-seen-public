// Judge panel + investigator vs the single local model, on labelled cases. Uses the local model only (free; the GPU is
// shared, so one request at a time). Claude stays the monitor's separate second opinion and is not called here.
//   node scripts/eval-panel.mjs --llama http://127.0.0.1:8090 [--live test/panel-live-cases.json] [--mal cases.json]
//        [--limit N] [--no-investigate] [--out out.json]
// --mal: extracted malware dirs (scripts/datadog-extract.py output, entries with .dir), judged from the archive alone.
import fs from 'node:fs';
import path from 'node:path';
import { PackageFiles } from '../src/engine/files.js';
import { scanPackage } from '../src/engine/scan.js';
import { scoreContent, installTimeFiles } from '../src/engine/triage/content.js';
import { buildBundle } from '../src/engine/evidence/bundle.js';
import { judge } from '../src/engine/verdict/judge.js';
import { runPanel, voteFrom, consensus } from '../src/engine/verdict/panel.js';
import { investigate, rdapLookup } from '../src/engine/investigate/agent.js';
import { getJson } from '../src/engine/registry/http.js';
import { llamaChat } from '../monitor/llama.mjs';

const args = process.argv.slice(2);
const opt = k => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : null; };
const LIMIT = Number(opt('--limit') || 1e9);
// Never on the live monitor's llama-server: on 18 Dec this eval doubled every live model call for 3 h (07:39-10:55Z) and
// left a backlog for the rest of the day. Use another server (other card, laptop) or set EVAL_ON_LIVE=1 deliberately.
{ const u = opt('--llama') || process.env.LLAMA_URL || 'http://127.0.0.1:8090';
  if (/:8090\b/.test(u) && process.env.EVAL_ON_LIVE !== '1') { console.error('refusing to run against the live monitor llama-server (:8090); see comment, EVAL_ON_LIVE=1 to override'); process.exit(2); } }
const raw = llamaChat(opt('--llama') || process.env.LLAMA_URL || 'http://127.0.0.1:8090', { timeoutMs: 240000 });
let gpu = Promise.resolve(); let calls = 0;
const chat = req => { calls++; const run = gpu.then(() => raw(req)); gpu = run.catch(() => {}); return run; };
const MODEL = process.env.LLAMA_MODEL || 'local';
const judges = [
  { id: 'skeptic', lens: 'skeptic', chat, model: MODEL, local: true },
  { id: 'capabilities', lens: 'capabilities', chat, model: MODEL, local: true },
];
const INVESTIGATE = !args.includes('--no-investigate');
const rdap = rdapLookup(getJson);

function loadDir(dir) {
  const pkg = new PackageFiles();
  const walk = (d, rel) => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name), r = rel ? `${rel}/${e.name}` : e.name; if (e.isDirectory()) { if (e.name !== 'node_modules') walk(p, r); } else if (e.isFile()) { const st = fs.statSync(p); pkg.add(r, st.size <= 64e6 ? fs.readFileSync(p) : Buffer.alloc(0), st.size); } } };
  walk(dir, ''); return pkg;
}

async function local(c) {
  const pkg = loadDir(c.dir);
  const content = scoreContent(pkg);
  const bundle = buildBundle({ name: c.name, version: c.version, ecosystem: c.ecosystem }, pkg, content, [], [], []);
  const v = await judge(bundle, chat, { model: MODEL });
  const r = { verdict: v, staticStrong: content.strong };
  if (v.verdict !== 'benign' || content.strong.length) r.panel = await runPanel(bundle, judges, { prior: [voteFrom(v, { local: true })] });
  const unsure = r.panel ? r.panel.consensus === 'split' : v.verdict === 'suspicious';
  if (INVESTIGATE && unsure) {
    const inv = await investigate({ name: c.name, version: c.version, ecosystem: c.ecosystem }, pkg, chat, { installFiles: installTimeFiles(pkg), signals: content.rules, model: MODEL, rdap, maxSteps: 6 });
    const { transcript, ...keep } = inv; r.investigation = { ...keep, tools: transcript.map(t => t.tool) };
    if (inv.ok && r.panel) { r.panel.votes.push({ judge: 'investigator', model: MODEL, lens: 'investigator', local: true, ok: true, verdict: inv.verdict, confidence: inv.confidence, category: inv.category, evidenceCount: inv.findings.length }); Object.assign(r.panel, consensus(r.panel.votes)); }
  }
  return r;
}
async function live(c) {
  return scanPackage({ ecosystem: c.ecosystem, name: c.name, version: c.version }, { chat, forceJudge: true, skipOsv: true, escalate: false, judgeUnpopular: false, panel: judges, primaryLocal: true, investigate: INVESTIGATE ? { chat, model: MODEL, local: true, rdap, maxSteps: 6 } : null });
}

const cases = [];
if (opt('--live')) cases.push(...JSON.parse(fs.readFileSync(opt('--live'))).items);
if (opt('--mal')) cases.push(...JSON.parse(fs.readFileSync(opt('--mal'))).map(c => ({ ...c, label: c.label || 'malicious' })));
const ONLY = opt('--only') ? new Set(opt('--only').split(',')) : null; // re-run named cases only
const rows = [];
for (const c of cases.filter(c => !ONLY || ONLY.has(c.name)).slice(0, LIMIT)) {
  const t0 = Date.now(), before = calls;
  let r; try { r = c.dir ? await local(c) : await live(c); } catch (e) { r = { error: String(e.message || e).slice(0, 160) }; }
  const v = r.verdict || {};
  const single = v.verdict === 'malicious' && (v.confidence ?? 0) >= 0.6;
  const row = { eco: c.ecosystem, name: c.name, version: c.version, label: c.label, group: c.group || c.kind, error: r.error || r.judgeError || null,
    single, singleVerdict: v.verdict || null, panel: r.panel?.consensus || (v.verdict === 'benign' ? 'benign' : null), decidedBy: r.panel?.decidedBy || null, agree: r.panel?.agree ?? null, of: r.panel?.of ?? null,
    votes: (r.panel?.votes || []).map(x => `${x.lens}:${x.ok ? x.verdict : 'err ' + (x.error || '').slice(0, 80)}${x.ok && x.confidence != null ? '@' + x.confidence : ''}`),
    investigated: !!r.investigation, invVerdict: r.investigation?.verdict || null, invFindings: r.investigation?.findings?.length ?? null, invTools: r.investigation?.tools || null, invError: r.investigation?.error || r.investigation?.problems?.join('; ') || null,
    decision: r.decision || null, calls: calls - before, sec: Math.round((Date.now() - t0) / 1000) };
  rows.push(row);
  console.log(JSON.stringify(row));
}
const sum = {};
for (const r of rows) { const k = `${r.label}/${r.group}`; const s = sum[k] ||= { n: 0, errors: 0, singleFlag: 0, panelMalicious: 0, byInvestigator: 0, panelSplit: 0, investigated: 0, calls: 0 }; s.n++; if (r.error && !r.singleVerdict) { s.errors++; continue; } s.singleFlag += r.single; s.panelMalicious += r.panel === 'malicious'; s.panelSplit += r.panel === 'split'; s.byInvestigator += r.decidedBy === 'investigator'; s.investigated += r.investigated; s.calls += r.calls; }
console.table(sum);
if (opt('--out')) fs.writeFileSync(opt('--out'), JSON.stringify({ at: new Date().toISOString(), model: MODEL, rows, sum }, null, 1));
