// Benign backtest set per ecosystem: popular packages (latest), their prereleases (canary/next/dev/beta),
// random recent releases from each registry's public feed, and the live false alarms of 16 Dec 2026.
// Recent releases are "presumed benign": any hit there is reviewed by hand before it counts as a false alarm.
//   node scripts/build-benign.mjs [perGroup=100] > test/benign-backtest.json
import fs from 'node:fs';

const N = Number(process.argv[2] || 100);
const UA = { 'user-agent': 'first-seen-backtest/0.1 (package malware scanner research)' };
const j = async (u, h = {}) => { const r = await fetch(u, { headers: { accept: 'application/json', ...UA, ...h } }); if (!r.ok) throw new Error(`${r.status} ${u}`); return r.json(); };
let seed = 20261216; const rnd = () => (seed = (seed * 1103515245 + 12345) % 2 ** 31) / 2 ** 31;
const sample = (a, n) => { const c = [...a]; for (let i = c.length - 1; i > 0; i--) { const k = Math.floor(rnd() * (i + 1)); [c[i], c[k]] = [c[k], c[i]]; } return c.slice(0, n); };
const pop = eco => JSON.parse(fs.readFileSync(new URL(`../src/engine/data/${eco}-popular.json`, import.meta.url)));
const out = [];
const add = (ecosystem, name, version, group) => out.push({ ecosystem, name, version, label: 'benign', group });

// Live false alarms (monitor, 16 Dec 2026): must stay quiet.
for (const [e, n, v] of [
  ['npm', 'storybook', '11.0.7'], ['npm', '@storybook/react', '11.0.7'], ['npm', '@carbon/themes', '11.88.0'],
  ['npm', '@powerhousedao/codegen', '6.3.0-dev.26'], ['npm', '@powerhousedao/codegen', '6.2.4'],
  ['npm', '@controleonline/ui-ppc', '1.0.71'], ['npm', '@controleonline/ui-ppc', '1.0.72'],
  ['npm', '@burdenoff/microfe-vibecontrols', '2026.1216.1'], ['npm', '@lblod/say-roadsign-regulation-plugin', '3.3.0'],
]) add(e, n, v, 'live-fp');
for (const scope of ['@central-icons-solid', '@swishapp/react', '@accounter/server', 'iterate', '@astryxdesign/cli', '@neurodyn/react-ar']) {
  // newest versions of the scopes / packages that alarmed live
  try {
    if (scope.includes('/') || !scope.startsWith('@')) { const p = await j(`https://registry.npmjs.org/${scope.replace('/', '%2f')}`); const vs = Object.keys(p.time).filter(v => p.versions?.[v]).sort((a, b) => new Date(p.time[b]) - new Date(p.time[a])).slice(0, 2); for (const v of vs) add('npm', scope, v, 'live-fp'); }
    else { const s = await j(`https://registry.npmjs.org/-/v1/search?text=scope:${scope.slice(1)}&size=7`); for (const o of s.objects) add('npm', o.package.name, o.package.version, 'live-fp'); }
  } catch (e) { console.error('live-fp', scope, e.message); }
}

// npm
for (const n of sample(pop('npm'), N)) add('npm', n, null, 'popular');
for (const n of sample(pop('npm'), 4 * N)) {
  if (out.filter(x => x.group === 'prerelease' && x.ecosystem === 'npm').length >= N) break;
  try { const p = await j(`https://registry.npmjs.org/${n.replace('/', '%2f')}`, { accept: 'application/vnd.npm.install-v1+json' });
    const pre = Object.entries(p['dist-tags'] || {}).filter(([t, v]) => t !== 'latest' && /-/.test(v)).map(([, v]) => v);
    if (pre.length) add('npm', n, pre[0], 'prerelease'); } catch { /* skip */ }
}
{ const ch = await j(`https://replicate.npmjs.com/registry/_changes?limit=${6 * N}&descending=true`);
  const names = [...new Set(ch.results.map(r => r.id).filter(id => !id.startsWith('_design')))];
  for (const n of sample(names, N)) add('npm', n, null, 'recent'); }

// PyPI
for (const n of sample(pop('pypi').filter(n => n !== 'aaaaaaaaa'), N)) add('pypi', n, null, 'popular');
{ const xml = await (await fetch('https://pypi.org/rss/updates.xml', { headers: UA })).text();
  const items = [...xml.matchAll(/<item>\s*<title>([^<]+) ([^<\s]+)<\/title>/g)].map(m => [m[1], m[2]]);
  for (const [n, v] of sample(items, N)) add('pypi', n, v, 'recent'); }

// crates.io
for (const n of sample(pop('crates'), N)) add('crates', n, null, 'popular');
{ const s = await j('https://crates.io/api/v1/summary');
  const more = (await j('https://crates.io/api/v1/crates?sort=new&per_page=100')).crates;
  const recent = [...s.new_crates, ...s.just_updated, ...more].map(c => [c.name, c.newest_version || c.max_version]);
  for (const [n, v] of sample(recent, N)) add('crates', n, v, 'recent'); }

// RubyGems
for (const n of sample(pop('rubygems'), N)) add('rubygems', n, null, 'popular');
{ const a = [...await j('https://rubygems.org/api/v1/activity/just_updated.json'), ...await j('https://rubygems.org/api/v1/activity/latest.json')];
  for (const g of sample(a, N)) add('rubygems', g.name, g.version, 'recent'); }

// Open VSX
for (const n of sample(pop('openvsx'), N)) add('openvsx', n, null, 'popular');
{ const s = await j(`https://open-vsx.org/api/-/search?sortBy=timestamp&sortOrder=desc&size=${Math.min(100, N)}`);
  for (const x of s.extensions) add('openvsx', `${x.namespace}.${x.name}`, x.version, 'recent'); }

const seen = new Set();
const uniq = out.filter(c => { const k = `${c.ecosystem}:${c.name}@${c.version}`; if (seen.has(k)) return false; seen.add(k); return true; });
console.error(Object.entries(uniq.reduce((a, c) => (a[`${c.ecosystem}/${c.group}`] = (a[`${c.ecosystem}/${c.group}`] || 0) + 1, a), {})));
process.stdout.write(JSON.stringify(uniq, null, 0).replace(/\},\{/g, '},\n{') + '\n');
