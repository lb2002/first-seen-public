// Metadata signals on labelled sets: how often each fires on benign releases vs malware (no model calls).
// node scripts/eval-provenance.mjs [--deep] [--limit N]
import { readFileSync, writeFileSync } from 'node:fs';
import { REGISTRIES } from '../src/engine/scan.js';
import { provenance } from '../src/engine/triage/provenance.js';
const deep = process.argv.includes('--deep');
const limit = Number(process.argv[process.argv.indexOf('--limit') + 1]) || 1e9;
const benign = JSON.parse(readFileSync('test/benign-backtest.json')).filter(x => ['npm', 'pypi'].includes(x.ecosystem)).slice(0, limit);
const mal = JSON.parse(readFileSync('test/backtest/malicious-cases.json')).filter(x => ['npm', 'pypi'].includes(x.ecosystem)).slice(0, limit);
const rows = [];
async function one(c, label) {
  const reg = REGISTRIES[c.ecosystem];
  try {
    const doc = await reg.doc(c.name);
    if (!doc) return rows.push({ ...c, label, status: 'gone' });
    // For removed malicious versions the registry document no longer has the version entry: use the release time only.
    const info = reg.versionInfo(doc, c.version) || {};
    const fake = info.version === c.version ? info : { ...info, version: c.version, publishedAt: null };
    // Evaluate as of the release time, so "created in the last 7 days" means what it meant then.
    const t = c.ecosystem === 'npm' ? doc.time?.[c.version] : null;
    const now = t ? new Date(new Date(t).getTime() + 60e3) : new Date();
    const p = await provenance(c.ecosystem, doc, fake, { now, deep });
    rows.push({ eco: c.ecosystem, name: c.name, version: c.version, label, group: c.group || c.kind, present: info.version === c.version, score: p.score, ids: p.signals.map(s => s.id), facts: p.facts });
  } catch (e) { rows.push({ ...c, label, status: 'error', error: String(e.message).slice(0, 120) }); }
}
const all = [...benign.map(c => [c, 'benign']), ...mal.map(c => [c, 'malicious'])];
for (let i = 0; i < all.length; i += 8) await Promise.all(all.slice(i, i + 8).map(([c, l]) => one(c, l)));
writeFileSync('/tmp/prov-eval.json', JSON.stringify(rows, null, 1));
const groups = {};
for (const r of rows) { const k = `${r.label}/${r.eco}/${r.group}`; const g = groups[k] ||= { n: 0, gone: 0, fired: 0, score4: 0, ids: {} }; if (r.status) { g.gone++; continue; } g.n++; if (r.ids.length) g.fired++; if (r.score >= 4) g.score4++; for (const id of r.ids) g.ids[id] = (g.ids[id] || 0) + 1; }
console.table(Object.fromEntries(Object.entries(groups).map(([k, g]) => [k, { n: g.n, gone: g.gone, anySignal: g.fired, score4plus: g.score4, ids: JSON.stringify(g.ids) }])));
