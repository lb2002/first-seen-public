// Replays the publication gate (src/engine/verdict/gate.js) on every live flag the monitor ever made, with the facts and
// verdicts recorded at the time, labelled by what we later learned (true find / false positive / unclear).
//   node scripts/replay-live.mjs <live-flags.jsonl> [--labels labels.json] [--fixture test/regression-live.json]
// Without --fixture it prints the table. With it, it writes the slim regression fixture that test/unit/live-replay.test.mjs
// checks on every `npm test`, so each future change to the gate is measured against our past mistakes.
import fs from 'node:fs';
import { ledgerWorthy, publishable, evidence } from '../src/engine/verdict/gate.js';
import { scanPackage } from '../src/engine/scan.js';

const args = process.argv.slice(2), opt = k => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : null; };
const src = args.find(a => !a.startsWith('--') && a !== opt('--labels') && a !== opt('--fixture'));
const labels = opt('--labels') ? JSON.parse(fs.readFileSync(opt('--labels'), 'utf8')) : {};

/** Only what the gate reads, so the fixture stays small and holds no payload text. */
export function slim(x) {
  // Rows from before 17 Dec kept no verdict. Every row was flagged by the model, so the replay assumes the worst case:
  // the primary judge said yes (malicious 0.9 for a block, suspicious 0.75 with a harm category otherwise).
  const v = x.verdict || { verdict: x.decision === 'block' ? 'malicious' : 'suspicious', confidence: x.decision === 'block' ? 0.9 : 0.75, category: x.category && x.category !== 'none' && x.category !== 'protestware' ? x.category : 'other', assumed: true };
  return {
    ecosystem: x.eco || x.ecosystem, name: x.name, version: x.version, decision: x.decision === 'pass' || !x.decision ? 'warn' : x.decision,
    createdAt: x.createdAt || null, versionCount: x.versionCount ?? null,
    verdict: { verdict: v.verdict, confidence: v.confidence, category: v.category, ...(v.assumed ? { assumed: true } : {}) },
    strongRules: x.strongRules ?? null, staticRules: x.staticRules ?? null,
    registryFacts: x.registryFacts || [], signals: (x.signals || []).map(s => String(s).slice(0, 200)),
    installFiles: x.installFiles || [], ruleHits: (x.ruleHits || []).map(h => ({ rule: h.rule, path: h.path })),
    ...(x.secondOpinion ? { secondOpinion: { ok: !!x.secondOpinion.ok, ...(x.secondOpinion.verdict?.verdict ? { verdict: { verdict: x.secondOpinion.verdict.verdict, confidence: x.secondOpinion.verdict.confidence, category: x.secondOpinion.verdict.category } } : {}) } } : {}),
  };
}

export function replay(rows, now = new Date('2026-12-18T00:00:00Z')) {
  return rows.map(r => {
    // alone: what the facts and the primary judge publish before Claude answers; withClaude: after its recorded answer
    return { key: `${r.ecosystem}:${r.name}@${r.version}`, label: r.label, alone: publishable(r, { now }), withClaude: ledgerWorthy(r, { now }), basis: evidence(r, { now }), claude: r.secondOpinion ? (r.secondOpinion.verdict ? r.secondOpinion.ok : 'error') : null };
  });
}

if (src) {
  const rows = fs.readFileSync(src, 'utf8').trim().split('\n').filter(Boolean).map(l => JSON.parse(l)).map(x => {
    const s = slim(x), k = `${s.ecosystem}:${s.name}@${s.version}`;
    return { ...s, label: labels[k] || labels[`${s.ecosystem}:${s.name}`] || x.label || (x.state === 'revealed' ? 'tp' : x.state === 'retracted' ? 'fp' : 'unclear') };
  });
  // --rescan: refresh the static and registry facts with the current engine where the release can still be downloaded
  // (static tiers only, no model); the recorded verdict and Claude's answer are kept. Rows that are gone keep their facts.
  if (args.includes('--rescan')) {
    let i = 0, n = 0;
    await Promise.all(Array.from({ length: 6 }, async () => { while (i < rows.length) { const r = rows[i++];
      try {
        const s = await scanPackage({ ecosystem: r.ecosystem, name: r.name, version: r.version }, { skipOsv: true, evalMode: true });
        if (s.decision === 'error' || !s.version || s.removedByRegistry) continue;
        // a repo the Hub disabled, or an archive that is gone, scans empty: keep what was recorded
        if (!(s.ruleHits || []).length && (r.ruleHits || []).length) continue;
        Object.assign(r, { strongRules: s.strongRules ?? [], staticRules: s.staticRules ?? [], registryFacts: s.registryFacts || [], signals: (s.signals || []).map(x => String(x).slice(0, 200)), installFiles: s.installFiles || [], ruleHits: (s.ruleHits || []).map(h => ({ rule: h.rule, path: h.path })), createdAt: s.createdAt || r.createdAt, versionCount: s.versionCount ?? r.versionCount, rescanned: true });
        n++;
      } catch { /* gone or unreadable: keep the recorded facts */ }
    } }));
    console.error(`rescanned ${n}/${rows.length}`);
  }
  const out = replay(rows);
  const by = l => out.filter(o => o.label === l);
  for (const o of out) console.log(`${o.label.padEnd(7)} ${o.withClaude ? 'PUBLISH' : 'hold   '} ${o.claude === true ? '(Claude agreed)  ' : o.claude === false ? (o.withClaude ? '(Claude no, exempt)' : '(Claude vetoed) ') : '(no Claude answer)'} ${o.basis.join('+').padEnd(24)} ${o.key}`);
  console.log(`\ntrue finds kept: ${by('tp').filter(o => o.withClaude).length}/${by('tp').length}; false positives published: ${by('fp').filter(o => o.withClaude).length}/${by('fp').length}; unclear published: ${by('unclear').filter(o => o.withClaude).length}/${by('unclear').length}`);
  if (opt('--fixture')) fs.writeFileSync(opt('--fixture'), JSON.stringify({ note: 'Live flags since 16 Dec 2026 with the facts and verdicts recorded at the time (scripts/replay-live.mjs). Labels: tp = confirmed malware, fp = retracted false positive.', at: new Date().toISOString(), rows }, null, 1) + '\n');
}
