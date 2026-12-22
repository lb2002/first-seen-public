// Historical backtest of the static stage (stage 1: metadata + content rules + registry facts), per ecosystem, no LLM.
// Malicious: extracted archives on disk (e.g. DataDog malicious-software-packages-dataset), described in a cases file.
// Benign: live registry versions (popular, random recent, prereleases, past live false alarms), fetched and scanned like the monitor does.
//
//   node scripts/backtest.mjs --mal mal-cases.json --ben test/benign-backtest.json [--out report.json] [--phantom] [--limit N]
//   node scripts/backtest.mjs --mal cases.json --ben empty.json --forge <webtrigger URL>   (env FIRST_SEEN_KEY): Claude via the app, held-out
//
// Per case it records what each stage of the pipeline would do with it:
//   routed      triage score >= 4 or a registry fact: the local model / Claude get to see it (recall ceiling of stages 2-3)
//   hardFact    a strong rule or registry fact: the monitor may put a block on an established package into the ledger
//   staticWarn  triage score >= 12: what the Forge app shows when no model can be asked (quota out)
import fs from 'node:fs';
import path from 'node:path';
import { PackageFiles } from '../src/engine/files.js';
import { scanPackage, REGISTRIES } from '../src/engine/scan.js';
import { scoreMeta } from '../src/engine/triage/meta.js';
import { cloneOf as openvsxCloneOf } from '../src/engine/registry/openvsx.js';
import { scoreContent, installTimeFiles, STRONG, riskDelta, vsixReach, vsixPulls } from '../src/engine/triage/content.js';
import { unreadableImports, youngAdditions } from '../src/engine/triage/phantom.js';
import { setFetch } from '../src/engine/registry/http.js';
import crypto from 'node:crypto';
import { buildBundle, diffExcerpts } from '../src/engine/evidence/bundle.js';
import { judge } from '../src/engine/verdict/judge.js';
import { llamaChat } from '../monitor/llama.mjs';



const args = process.argv.slice(2);
const opt = k => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : null; };
const flag = k => args.includes(k);
const LIMIT = Number(opt('--limit') || 1e9);
const ROUTE = 4, WARN = 12;
// --judge URL: stage 2 with the local model (llama-server, OpenAI API). Malicious cases are judged whether routed or not
// (so both the monitor pipeline, routed AND flagged, and the app pipeline, which judges every unpopular package, can be
// reported); benign cases are judged only when routed, as in the monitor. One request at a time: the GPU is shared.
const JUDGE = opt('--judge');
let gpu = Promise.resolve();
const rawChat = JUDGE ? llamaChat(JUDGE, { timeoutMs: 240000 }) : null;
const chat = rawChat ? req => { const run = gpu.then(() => rawChat(req)); gpu = run.catch(() => {}); return run; } : null;
// --forge URL (key in env FIRST_SEEN_KEY): the same offline bundles judged by Claude through the app's webtrigger (op judge),
// Haiku first and Sonnet for anything not clearly benign, as in production. Counts against the app's daily AI cap.
const FORGE = opt('--forge');
// The app caps Claude at $0.80 per hour and 400 calls per UTC day. A long held-out run waits for the next hour when the
// hourly cap answers (up to 8 times) instead of recording errors, and stops judging once the daily cap is reached.
let dailyCapHit = false;
async function forgeJudge(bundle, installFact) {
  if (dailyCapHit) return { ok: false, verdict: 'error', summary: 'daily AI cap reached earlier in this run' };
  for (let wait = 0; ; wait++) {
    const v = await forgeJudgeOnce(bundle, installFact);
    const msg = String(v?.summary || v?.error || '');
    const failed = v?.verdict === 'error' || v?.ok === false;
    if (failed && /hourly AI limit/i.test(msg) && wait < 8) {
      const ms = 3600e3 - (Date.now() % 3600e3) + 30e3; process.stderr.write(`hourly AI limit: waiting ${Math.round(ms / 60e3)} min\n`);
      await new Promise(res => setTimeout(res, ms)); continue;
    }
    if (failed && /daily|calls per day|cap reached/i.test(msg)) dailyCapHit = true;
    return v;
  }
}
async function forgeJudgeOnce(bundle, installFact) {
  const r = await fetch(FORGE, { method: 'POST', headers: { 'content-type': 'application/json', 'x-first-seen-key': process.env.FIRST_SEEN_KEY || '' },
    body: JSON.stringify({ op: 'judge', bundle: { header: bundle.header, excerpts: bundle.excerpts }, installFact }), signal: AbortSignal.timeout(120000) });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) return { ok: false, verdict: 'error', summary: j.error || `HTTP ${r.status}` };
  return j.verdict;
}
const verdictOf = v => !v ? null : { verdict: v.verdict, confidence: v.confidence ?? null, category: v.category || null, ok: v.ok !== false,
  flagged: v.verdict === 'malicious' || v.verdict === 'suspicious', block: (v.verdict === 'malicious' && (v.confidence ?? 0) >= 0.6) || (v.verdict === 'suspicious' && (v.confidence ?? 0) >= 0.9 && ['dep_confusion_probe', 'exfiltration', 'credential_theft', 'remote_payload', 'backdoor'].includes(v.category) && (v.evidence || []).some(e => e.kind !== 'manifest')), summary: (v.summary || '').slice(0, 200) };
const HARD_SIGNAL = /nobody can read|not on the registry|created \d+h ago(?! by a maintainer)/;

// --cache DIR: keep every registry response on disk, so before/after runs see the same bytes (and run in seconds).
if (opt('--cache')) {
  const dir = opt('--cache'); fs.mkdirSync(dir, { recursive: true });
  const real = globalThis.fetch.bind(globalThis);
  setFetch(async (url, init) => {
    const key = crypto.createHash('sha256').update(url + JSON.stringify(init?.headers || {})).digest('hex');
    const f = path.join(dir, key);
    if (fs.existsSync(f)) { const { status, body } = JSON.parse(fs.readFileSync(f + '.meta', 'utf8')); return new Response(status === 404 || status === 204 ? null : fs.readFileSync(f), { status }); }
    const r = await real(url, init);
    const buf = Buffer.from(await r.arrayBuffer());
    if (r.status < 500) { fs.writeFileSync(f, buf); fs.writeFileSync(f + '.meta', JSON.stringify({ status: r.status, url })); }
    return new Response(r.status === 404 || r.status === 204 ? null : buf, { status: r.status });
  });
}

// A .vsix ships its node_modules (the live scan reads them, within the archive budget); npm/PyPI tarballs do not.
function loadDir(dir, { withModules = false } = {}) {
  const pkg = new PackageFiles();
  const walk = (d, rel) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, e.name), r = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) { if (withModules || e.name !== 'node_modules') walk(p, r); }
      else if (e.isFile()) { const st = fs.statSync(p); pkg.add(r, st.size <= 64_000_000 ? fs.readFileSync(p) : Buffer.alloc(0), st.size); }
    }
  };
  walk(dir, '');
  return pkg;
}

/** Registry facts we can still reconstruct from the archive alone (no publish dates, no maintainers). */
function localInfo(c, pkg) {
  const base = { ecosystem: c.ecosystem, name: c.name, version: c.version, createdAt: null };
  if (c.ecosystem === 'npm') {
    let m = {}; try { m = JSON.parse(pkg.text('package.json') || '{}'); } catch { /* broken manifest */ }
    const hooks = Object.keys(m.scripts || {}).filter(k => ['preinstall', 'install', 'postinstall'].includes(k));
    return { ...base, installScripts: hooks, gypfile: pkg.has('binding.gyp'), bin: typeof m.bin === 'object' && m.bin ? Object.keys(m.bin) : (m.bin ? [c.name] : []),
      hasRepository: !!m.repository, dependencies: Object.entries({ ...(m.dependencies || {}), ...(m.optionalDependencies || {}) }) };
  }
  if (c.ecosystem === 'pypi') {
    const meta = pkg.text('PKG-INFO') || pkg.paths().map(p => /\.dist-info\/METADATA$/.test(p) ? pkg.text(p) : null).find(Boolean) || '';
    return { ...base, hasRepository: /github\.com|gitlab\.com|bitbucket\.org|codeberg/.test(meta), sdistOnly: !pkg.paths().some(p => /\.dist-info\//.test(p)) };
  }
  if (c.ecosystem === 'openvsx') {
    let m = {}; try { m = JSON.parse(pkg.text('extension/package.json') || '{}'); } catch { /* */ }
    const repo = typeof m.repository === 'string' ? m.repository : m.repository?.url || '';
    return { ...base, displayName: m.displayName || '', repository: repo, verified: false, hasRepository: /github|gitlab|bitbucket|codeberg/.test(repo) };
  }
  return { ...base, hasRepository: true };
}

async function scanLocal(c) {
  const pkg = loadDir(c.dir, { withModules: c.ecosystem === 'openvsx' });
  const info = localInfo(c, pkg);
  if (c.ecosystem === 'openvsx' && !flag('--offline')) info.cloneOf = await openvsxCloneOf(info).catch(() => null);
  const meta = scoreMeta(info, new Date(), { evalMode: true });
  const content = scoreContent(pkg);
  const extra = [];
  if (flag('--phantom') && c.ecosystem === 'npm') {
    for (const ph of await unreadableImports(pkg, c.name, info.dependencies || [], 30, { installFiles: installTimeFiles(pkg) }).catch(() => [])) extra.push(`loads ${ph.name}, which nobody can read on the public registry`);
  }
  // --deps: what scan.js learns from the registry for npm (youngAdditions), replayed at the release's own publish time:
  // dependencies this release added over the one before, and how old each was then (hijacked @mastra/* added easy-day-js).
  if (flag('--deps') && c.ecosystem === 'npm') {
    try {
      const doc = await REGISTRIES.npm.doc(c.name);
      const when = doc?.time || {};
      const sampleDay = /(\d{4}-\d{2}-\d{2})/.exec(c.sample || '')?.[1];
      const t0 = when[c.version] ? new Date(when[c.version]) : sampleDay ? new Date(sampleDay + 'T23:59:59Z') : null;
      const before = Object.keys(doc?.versions || {}).filter(v => v !== c.version && when[v] && t0 && new Date(when[v]) < t0).sort((a, b) => new Date(when[b]) - new Date(when[a]));
      if (before.length) {
        const pv = doc.versions[before[0]];
        const had = new Set(Object.keys({ ...(pv.dependencies || {}), ...(pv.optionalDependencies || {}) }));
        let m = {}; try { m = JSON.parse(pkg.text('package.json') || '{}'); } catch { /* */ }
        const added = (info.dependencies || []).map(([n]) => n).filter(n => !had.has(n));
        const young = await youngAdditions({ ...info, optionalDependencies: Object.keys(m.optionalDependencies || {}), addedDependencies: added, previousMaintainers: (pv.maintainers || []).map(x => x.name) }, t0);
        for (const y of young) {
          if (y.publicOrg || y.sameOwner) continue; // scan.js shows these to the judge as soft signals
          extra.push(y.ageHours == null ? `update adds ${y.name}, which is not on the registry` : `update adds ${y.name}, created ${y.ageHours}h ago`);
        }
      }
    } catch (e) { /* registry unavailable: no registry facts, as in the static run */ }
  }
  // --prev: compare with the release published just before this one (what scan.js does for established packages)
  let deltaScore = 0, strong = content.strong, prevNote = null, diffs = [];
  const risky = content.strong.length > 0 || content.hits.some(h => content.installFiles.includes(h.path));
  // With a judge, every established package gets the comparison (scan.js shows the judge what the release added).
  if (flag('--prev') && (risky || JUDGE || FORGE) && (c.ecosystem === 'npm' || c.ecosystem === 'pypi')) {
    try {
      const reg = REGISTRIES[c.ecosystem];
      const doc = await reg.doc(c.name);
      const when = c.ecosystem === 'npm' ? (t => t.time || {})(doc) : Object.fromEntries(Object.entries(doc?.releases || {}).map(([v, fs]) => [v, fs[0]?.upload_time_iso_8601]).filter(([, t]) => t));
      const sampleDay = /(\d{4}-\d{2}-\d{2})/.exec(c.sample || '')?.[1];
      const t0 = when[c.version] ? new Date(when[c.version]) : sampleDay ? new Date(sampleDay + 'T00:00:00Z') : null;
      const avail = c.ecosystem === 'npm' ? Object.keys(doc?.versions || {}) : Object.keys(doc?.releases || {}).filter(v => doc.releases[v].length);
      const before = avail.filter(v => v !== c.version && when[v] && t0 && new Date(when[v]) < t0).sort((a, b) => new Date(when[b]) - new Date(when[a]));
      if (before.length && (doc ? (c.ecosystem === 'npm' ? Object.keys(doc.versions).length : Object.keys(doc.releases).length) : 0) >= 10) {
        const prevInfo = reg.versionInfo(doc, before[0]);
        const prev = await reg.fetchFiles(prevInfo);
        if (JUDGE || FORGE) diffs = diffExcerpts(pkg, prev);
        const d = riskDelta(content, scoreContent(prev));
        prevNote = `${before[0]}: +${d.added.join(',')} =${d.kept.join(',')}`;
        if (d.added.length) deltaScore = 4;
        const age = (t0 - new Date(when[before[0]])) / 864e5;
        if (!d.added.length && d.kept.length && age >= 14) strong = [];
      }
    } catch (e) { prevNote = 'prev failed: ' + e.message.slice(0, 60); }
  }
  let judged = null;
  if (FORGE && c.label === 'malicious') {
    const bundle = buildBundle({ name: c.name, version: c.version, ecosystem: c.ecosystem }, pkg, content, meta.reasons, extra, diffs);
    judged = verdictOf(await forgeJudge(bundle, strong.length > 0).catch(e => ({ ok: false, verdict: 'error', summary: String(e.message || e) })));
  } else if (chat) {
    const bundle = buildBundle({ name: c.name, version: c.version, ecosystem: c.ecosystem }, pkg, content, meta.reasons, extra, diffs);
    judged = verdictOf(await judge(bundle, chat).catch(e => ({ ok: false, verdict: 'error', summary: String(e.message || e) })));
  }
  let vsixManifest = null; if (c.ecosystem === 'openvsx') { try { vsixManifest = JSON.parse(pkg.text('extension/package.json') || 'null'); } catch { /* */ } }
  const reach = vsixReach(content, info) || vsixPulls(vsixManifest, info);
  // hard-fact floor (scan.js): a location-aware strong rule keeps a 'benign' answer at warn
  const installFact = strong.length > 0;
  return { judged, installFact, diffFiles: diffs.length, prevNote, strongRules: strong, hits: content.hits, triageScore: Math.max(deltaScore + meta.score + content.score + extra.length * 4, reach ? ROUTE : 0), signals: [...meta.reasons, ...extra, ...(reach ? [reach] : [])], staticRules: content.rules, files: pkg.paths().length };
}

async function scanLive(c) {
  const r = await scanPackage({ ecosystem: c.ecosystem, name: c.name, version: c.version }, { chat, skipOsv: true, judgeUnpopular: false, escalate: false });
  if (chat) r.judgedVerdict = r.judged ? verdictOf(r.verdict) : null;
  r.installFact = !!r.hardFactOverride || (r.strongRules || []).length > 0;
  return r;
}

function classify(r) {
  const extra = (r.signals || []).some(s => /nobody can read|update adds|not on the public/.test(s));
  const strongRules = r.strongRules ?? (r.staticRules || []).filter(x => STRONG.has(x));
  return {
    routed: (r.triageScore ?? 0) >= ROUTE || extra,
    hardFact: (r.signals || []).some(s => HARD_SIGNAL.test(s)) || strongRules.length > 0,
    staticWarn: (r.triageScore ?? 0) >= WARN || extra,
    strongRules,
  };
}

async function pool(items, n, fn) { const out = []; let i = 0; await Promise.all(Array.from({ length: n }, async () => { while (i < items.length) { const k = i++; out[k] = await fn(items[k]); } })); return out; }

const cases = [];
// DataDog stores scoped npm names as @scope@name
const fixName = c => c.ecosystem === 'npm' && /^@[^@/]+@/.test(c.name) ? { ...c, name: c.name.replace(/^(@[^@/]+)@/, '$1/') } : c;
if (opt('--mal')) cases.push(...JSON.parse(fs.readFileSync(opt('--mal'))).filter(c => c.files !== 0).map(fixName));
if (opt('--ben')) cases.push(...JSON.parse(fs.readFileSync(opt('--ben'))));
// --per N: stratified sample, N cases per ecosystem/kind (or group), fixed seed, so runs are comparable
let todo = cases;
if (opt('--per')) {
  const per = Number(opt('--per')); let seed = 42; const rnd = () => (seed = (seed * 1103515245 + 12345) % 2 ** 31) / 2 ** 31;
  const groups = {}; for (const c of cases) (groups[`${c.ecosystem}/${c.label}/${c.group || c.kind}`] ||= []).push(c);
  todo = Object.values(groups).flatMap(g => { const x = [...g]; for (let i = x.length - 1; i > 0; i--) { const k = Math.floor(rnd() * (i + 1)); [x[i], x[k]] = [x[k], x[i]]; } return x.slice(0, per); });
}
todo = todo.slice(0, LIMIT);
let done = 0;
const rows = await pool(todo, Number(opt('--workers') || 8), async c => {
  let r;
  try { r = c.dir ? await scanLocal(c) : await scanLive(c); }
  catch (e) { r = { decision: 'error', error: String(e.message || e) }; }
  if (r.decision === 'error') { if (++done % 50 === 0) process.stderr.write(`${done}/${todo.length}\n`); return { ...c, error: r.error }; }
  if (++done % 50 === 0) process.stderr.write(`${done}/${todo.length}\n`);
  return { ecosystem: c.ecosystem, name: c.name, version: r.version || c.version, label: c.label, kind: c.kind || null, year: Number(/(\d{4})-\d\d-\d\d-/.exec(c.sample || '')?.[1]) || null, group: c.group || null,
    triageScore: r.triageScore ?? 0, installFact: !!r.installFact, diffFiles: r.diffFiles ?? 0, judged: r.judged && typeof r.judged === 'object' ? r.judged : r.judgedVerdict ?? null, rules: r.staticRules || [], prevNote: r.prevNote, newInRelease: r.newInRelease, snips: opt('--snip') ? (r.ruleHits || r.hits || []).filter(h => h.rule === opt('--snip')).slice(0, 3).map(h => `${h.path}:${h.line} ${h.snippet || ''}`.slice(0, 220)) : undefined, signals: r.signals || [], ...classify(r) };
});

const pct = (a, b) => b ? `${(100 * a / b).toFixed(1)}%` : '-';
const summary = {};
for (const r of rows) {
  if (r.error) continue;
  const k = `${r.ecosystem}/${r.label}${r.group ? '/' + r.group : r.kind ? '/' + r.kind : ''}`;
  const s = summary[k] ||= { n: 0, routed: 0, hardFact: 0, staticWarn: 0, judged: 0, modelFlag: 0, modelBlock: 0, pipeFlag: 0, pipeBlock: 0, floorFlag: 0 };
  s.n++; for (const f of ['routed', 'hardFact', 'staticWarn']) if (r[f]) s[f]++;
  if (r.judged?.ok) { s.judged++; if (r.judged.flagged) s.modelFlag++; if (r.judged.block) s.modelBlock++; }
  // monitor pipeline: the model only sees routed packages
  if (r.routed && r.judged?.ok && r.judged.flagged) s.pipeFlag++;
  if (r.routed && r.judged?.ok && r.judged.block) s.pipeBlock++;
  // with the static floor: routed, and the model flags it OR a strong install-time fact turns 'benign' into a warning
  if (r.routed && r.judged?.ok && (r.judged.flagged || r.installFact)) s.floorFlag++;
}
console.log('\nset'.padEnd(42), 'n'.padStart(5), 'routed'.padStart(9), 'hardFact'.padStart(9), 'staticWarn'.padStart(11));
for (const [k, s] of Object.entries(summary).sort()) console.log(k.padEnd(41), String(s.n).padStart(5), pct(s.routed, s.n).padStart(9), pct(s.hardFact, s.n).padStart(9), pct(s.staticWarn, s.n).padStart(11),
  (JUDGE || FORGE) ? `  judged=${s.judged} model:flag ${pct(s.modelFlag, s.judged)} block ${pct(s.modelBlock, s.judged)} | pipeline:flag ${pct(s.pipeFlag, s.n)} block ${pct(s.pipeBlock, s.n)} +floor ${pct(s.floorFlag, s.n)}` : '');
if (JUDGE || FORGE) {
  const recent = rows.filter(r => !r.error && r.label === 'malicious' && r.year >= 2026);
  const f = x => recent.filter(x).length;
  console.log(`malicious from 2026 (newest): n=${recent.length} model flag ${pct(f(r => r.judged?.flagged), f(r => r.judged?.ok))} | pipeline flag ${pct(f(r => r.routed && r.judged?.flagged), recent.length)} +floor ${pct(f(r => r.routed && (r.judged?.flagged || (r.judged?.ok && r.installFact))), recent.length)}`);
}
const errors = rows.filter(r => r.error);
console.log(`errors: ${errors.length}`, errors.slice(0, 8).map(e => `${e.ecosystem}:${e.name}@${e.version} ${e.error?.slice(0, 80)}`));
if (opt('--out')) fs.writeFileSync(opt('--out'), JSON.stringify({ at: new Date().toISOString(), summary, rows }, null, 1));
