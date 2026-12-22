// Per-tier benchmark of the static tiers (no LLM, free): what each tier catches alone and what it sends to the judge.
//   NODE_USE_ENV_PROXY=1 node scripts/eval-tiers.mjs            -> test/tiers-report.json
// T0 registry metadata, T1 static code rules (strong rules only), T2 registry facts (phantom/young/unpinned deps),
// "routed" = the monitor would send it to the AI judge (T3). T3/T4 come from eval-llm runs on the same sets.
import fs from 'node:fs';
import { scanPackage } from '../src/engine/scan.js';
const clean = JSON.parse(fs.readFileSync('test/testset-clean.json'));
const raw = JSON.parse(fs.readFileSync('test/testset.json'));
const sets = {
  malicious: clean.malicious.filter(m => !/^0\.0\.0-stage$|^0\.0\.1-security$/.test(m.version)),
  benign: [...raw.benign, ...raw.recent],
  regression: JSON.parse(fs.readFileSync('test/regression-benign.json')).items,
};
const row = async it => {
  const r = await scanPackage(it, { skipOsv: true, evalMode: true, judgeUnpopular: false }).catch(e => ({ decision: 'error', error: String(e) }));
  const t = r.tiers || {};
  return { key: `${it.ecosystem || 'npm'}:${it.name}@${it.version}`, error: r.decision === 'error' ? r.error : null,
    t0: (t.t0_meta?.score ?? 0) >= 2, t1: (t.t1_static?.strong || []).length > 0, t2: (t.t2_facts?.count ?? 0) > 0,
    routed: (r.triageScore ?? 0) >= 4 || (t.t2_facts?.count ?? 0) > 0, score: r.triageScore ?? null, strong: t.t1_static?.strong || [], signals: r.signals || [] };
};
const report = { at: new Date().toISOString(), sets: {} }, rows = {};
for (const [name, items] of Object.entries(sets)) {
  const out = [];
  for (let i = 0; i < items.length; i += 6) out.push(...await Promise.all(items.slice(i, i + 6).map(row)));
  const ok = out.filter(r => !r.error), pct = f => +(ok.filter(f).length / Math.max(1, ok.length)).toFixed(3);
  report.sets[name] = { n: items.length, errors: out.length - ok.length, t0_meta: pct(r => r.t0), t1_static: pct(r => r.t1), t2_facts: pct(r => r.t2), any_static: pct(r => r.t0 || r.t1 || r.t2), routed_to_judge: pct(r => r.routed) };
  rows[name] = out;
}
console.log(JSON.stringify(report, null, 1));
fs.writeFileSync('test/tiers-report.json', JSON.stringify({ report, rows }, null, 1));
