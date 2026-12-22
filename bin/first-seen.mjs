#!/usr/bin/env node
// First Seen on your own machine: the same engine as the Forge apps and the live monitor, no Atlassian site needed.
// Static tiers (registry facts, install-time code rules), the public First Seen feed and OSV run locally.
// AI judge: a local OpenAI-compatible server (llama.cpp, Ollama) with --llama/--ollama, or, with no local model, the hosted
// First Seen check (Claude on Atlassian Forge) for packages the free tiers find suspicious. Only name + version are sent; --offline turns it off.
// Usage: first-seen [--llama URL] [--blind] [--json] <npm:name@ver | pypi:name==ver | name@ver | package.json | package-lock.json | requirements.txt | pyproject.toml> ...
// Exit code: 0 pass, 1 warn, 2 block, 3 error.
import { readFileSync, existsSync, statSync, readdirSync } from 'node:fs';
import { basename, join } from 'node:path';
import { homedir } from 'node:os';
import { scanPackage, changedPackages, kindOf, mcpServers, actionRefs, normalizeEcosystem, feedLookup, networkDecision, netHeadline, stricter, FEED_URL } from '../src/engine/index.js';
import { llamaChat } from '../monitor/llama.mjs';

const args = process.argv.slice(2);
const opt = { llama: null, model: null, blind: false, json: false, strict: false, force: false, offline: !!process.env.FIRST_SEEN_OFFLINE || process.env.FIRST_SEEN_ONLINE === '0' };
const CHECK_URL = process.env.FIRST_SEEN_CHECK_URL || 'https://40876ed7-60aa-4523-b5e8-397bf15fd809.hello.atlassian-dev.net/x1/0mhfA3d88BIC00C9ypTyMmcQjO0';
const targets = [];
// Guard mode: `first-seen npm install foo` checks foo first, then runs the real command.
const GUARD = /^(npm|pnpm|yarn|bun|pip|pip3|uv)$/;
let guardAt = args.findIndex(a => GUARD.test(a));
const guardCmd = guardAt >= 0 ? args.slice(guardAt) : null;
const own = guardAt >= 0 ? args.slice(0, guardAt) : args;
for (let i = 0; i < own.length; i++) {
  const a = own[i];
  if (a === '--llama') opt.llama = own[++i] || 'http://127.0.0.1:8080';
  else if (a === '--ollama') { opt.llama = process.env.OLLAMA_HOST || 'http://127.0.0.1:11434'; opt.model = own[++i] || 'qwen3:8b'; }
  else if (a === '--model') opt.model = own[++i];
  else if (a === '--strict') opt.strict = true;
  else if (a === '--force') opt.force = true;
  else if (a === '--dry-run') opt.dry = true;
  else if (a === '--blind') opt.blind = true;
  else if (a === '--offline') opt.offline = true;
  else if (a === '--verbose' || a === '-v') opt.verbose = true;
  else if (a === '--json') opt.json = true;
  // Only a *.sarif / *.sarif.json name is taken as the output file: `--sarif package-lock.json` must CHECK the lockfile, never overwrite it.
  else if (a === '--sarif') opt.sarif = own[i + 1] && /\.sarif(\.json)?$/i.test(own[i + 1]) ? own[++i] : 'first-seen.sarif';
  else if (a === '-h' || a === '--help') { usage(); process.exit(0); }
  else if (a === '--version' || a === '-V') { const { createRequire } = await import('node:module'); try { console.log(createRequire(import.meta.url)('../package.json').version); } catch { console.log('unknown'); } process.exit(0); }
  else if (a.startsWith('-')) { console.error(`first-seen: unknown option ${a} (see first-seen --help)`); process.exit(3); }
  else targets.push(a);
}
const PROJECT_FILES = [['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock', 'package.json'], ['uv.lock', 'poetry.lock', 'pdm.lock', 'Pipfile.lock', 'requirements.txt', 'pyproject.toml'], ['Cargo.lock', 'Cargo.toml'], ['Gemfile.lock', 'Gemfile']];
if (guardCmd) targets.push(...guardTargets(guardCmd));
// Project files per ecosystem, best first: a lockfile has the exact versions that get installed (and the transitive ones).
// Files an agent or CI runs from, next to the dependency files: MCP server config, editor extensions, GitHub Actions workflows.
const extraFiles = dir => {
  const at = n => (dir === '.' ? n : join(dir, n));
  const f = ['.mcp.json', '.vscode/extensions.json'].map(at).filter(x => existsSync(x));
  try { for (const n of readdirSync(at('.github/workflows'))) if (/\.ya?ml$/i.test(n)) f.push(at(`.github/workflows/${n}`)); } catch { /* no workflows */ }
  return f;
};
// No arguments: check the project in this folder (lockfile first, it has exact versions).
if (!targets.length && !guardCmd) {
  const pick = (...names) => names.find(n => existsSync(n));
  const found = [...PROJECT_FILES.map(names => pick(...names)).filter(Boolean), ...extraFiles('.')];
  if (!found.length) {
    console.error('first-seen: no package-lock.json, package.json, requirements.txt, pyproject.toml, Cargo or Gemfile in this folder.\nTry it on a known malicious package: npx first-seen npm:f0-errors@3.1.0\n');
    usage(); process.exit(3);
  }
  if (!opt.json) console.error(`first-seen: checking ${found.join(', ')} in this folder`);
  targets.push(...found);
}

/** Package arguments of an install command, as ecosystem specs. Flags, paths, URLs and git sources are left to the package manager. */
function guardTargets([tool, sub, ...rest]) {
  const py = /^(pip|pip3|uv)$/.test(tool);
  if (tool === 'uv') { if (sub !== 'pip' && sub !== 'add') return []; if (sub === 'pip') { sub = rest.shift(); } }
  // `npm ci` / bare `npm install` / `yarn` / `pnpm install` install what the lockfile says: check the project files
  // (security review 19 Dec: these ran unchecked).
  const bare = !rest.some(x => !x.startsWith('-'));
  if (sub === 'ci' || ((/^(install|i)$/.test(sub || '') || (!sub && /^(yarn|bun|pnpm)$/.test(tool))) && bare && !py)) return PROJECT_FILES.map(names => names.find(n => existsSync(n))).filter(Boolean);
  if (!/^(install|i|add)$/.test(sub || '')) return [];
  const out = [];
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i];
    // pip install -r requirements.txt: the file's packages are what gets installed
    if (py && (a === '-r' || a === '--requirement') && rest[i + 1]) { out.push(rest[++i]); continue; }
    if (py && /^(-r|--requirement=)./.test(a)) { out.push(a.replace(/^(-r|--requirement=)/, '')); continue; }
    if (a.startsWith('-')) { if (py && /^-(c|e|i)$|^--(constraint|editable|index-url|extra-index-url|target|prefix)$/.test(a)) i++; continue; }
    if (/^[.~/]|:\/\/|^git[+@]|\.(tgz|tar\.gz|whl|zip)$/.test(a)) continue;
    if (py) { const m = /^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?(?:==([^,;<>=!~\s]+))?/.exec(a); if (m) out.push(`pypi:${m[1]}${m[2] ? '==' + m[2] : ''}`); }
    else out.push(`npm:${a}`);
  }
  return out;
}

function usage() {
  console.log(`first-seen: check packages for new malware before you install them.

  first-seen                                (in a project folder: checks its lockfile / requirements / Cargo / Gemfile,
                                             .mcp.json and .github/workflows/*.yml)
  first-seen .github/workflows/ci.yml .mcp.json                  (GitHub Actions uses: and MCP servers)
  first-seen npm:left-pad@1.3.0 pypi:requests==2.32.3
  first-seen package-lock.json requirements.txt
  first-seen --llama http://127.0.0.1:8080 npm:some-new-pkg     (adds the local AI judge)
  first-seen --ollama qwen3:8b npm:some-new-pkg                   (local AI judge via Ollama)
  first-seen npm install some-pkg     first-seen pip install some-pkg
                                      (checks first, then installs; stops on block, asks on warn, --strict stops on warn, --force overrides, --dry-run only checks)
  first-seen --blind ...                                         (ignore OSV and the network feed, as if the package were brand new)
  first-seen --verbose package-lock.json                         (list every package; long lists show only findings)
  first-seen --sarif [file] ...                                  (also write SARIF 2.1.0, default first-seen.sarif, for code-scanning dashboards)
  first-seen --offline ...                                       (never ask the hosted AI review; static tiers only)
  first-seen --json ...                                          (machine-readable results)
  first-seen --version

Without a local model, packages the free tiers find suspicious get an AI review (Claude) from the hosted First Seen
check. Only the package name and version are sent.

Ecosystems: npm, pypi, crates, rubygems, openvsx, huggingface. Exit code: 0 pass, 1 warn, 2 block, 3 error.`);
}

function parseSpec(s) {
  let eco = 'npm', rest = s;
  if (/^[a-z]+:$/i.test(s)) { console.error(`first-seen: no package name in "${s}"`); process.exit(3); }
  const m = /^([a-z]+):(.+)$/i.exec(s);
  if (m) {
    if (!/^(npm|node|pypi|pip|py|python|crates?|cargo|rust|rubygems|gems?|ruby|openvsx|vsx|vscode|huggingface|hf)$/i.test(m[1])) { console.error(`first-seen: unknown ecosystem "${m[1]}" in ${s}. Use npm:, pypi:, crates:, rubygems:, openvsx: or huggingface:`); process.exit(3); }
    eco = normalizeEcosystem(m[1]); rest = m[2];
  }
  let name = rest, version = null;
  const eq = rest.indexOf('==');
  const pyRange = eco === 'pypi' ? /^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?\s*(?:~=|!=|<=|>=|<|>)/.exec(rest) : null;
  if (pyRange && !(eq > 0 && !/[<>~!]/.test(rest))) { name = pyRange[1]; version = null; } // `requests>=2.31`: a range, checked at the latest release
  else if (eq > 0) { name = rest.slice(0, eq).replace(/\[[^\]]*\]$/, ''); version = rest.slice(eq + 2); }
  else { const at = rest.lastIndexOf('@'); if (at > 0) { name = rest.slice(0, at); version = rest.slice(at + 1); } }
  if (eco === 'pypi') name = name.replace(/\[[^\]]*\]$/, '');
  if (!name.trim()) { console.error(`first-seen: no package name in "${s}"`); process.exit(3); }
  return { ecosystem: eco, name, version: version || null };
}

// A folder argument (".", "./app") means the project files in that folder, like running with no arguments there.
for (let i = 0; i < targets.length; i++) {
  const t = targets[i];
  if (!existsSync(t) || !statSync(t).isDirectory()) continue;
  const found = [...PROJECT_FILES.map(names => names.map(n => join(t, n)).find(f => existsSync(f))).filter(Boolean), ...extraFiles(t)];
  if (!found.length) { console.error(`first-seen: no package-lock.json, package.json, requirements.txt, pyproject.toml, Cargo or Gemfile in ${t}`); process.exit(3); }
  if (!opt.json) console.error(`first-seen: checking ${found.join(', ')}`);
  targets.splice(i, 1, ...found); i += found.length - 1;
}

const items = [], actionResults = [];
for (const t of targets) {
  // Looks like a file but is not there: say so instead of checking a package called "missing.json".
  if (!existsSync(t) && !/^[a-z]+:(?![\\/])/i.test(t) && (/[\\/]/.test(t) && !/^@[^/]+\/[^/]+$/.test(t) || /\.(json|lock|txt|toml|ya?ml)$/i.test(t) || /^(Gemfile|Pipfile)/.test(basename(t)))) {
    console.error(`first-seen: file not found: ${t}`); process.exit(3);
  }
  const kindPath = kindOf(t.replace(/\\/g, '/')) ? t.replace(/\\/g, '/') : basename(t); // workflows need their .github/workflows/ path
  if (existsSync(t) && kindOf(kindPath)) {
    const text = readFileSync(t, 'utf8');
    // A broken lockfile must not read as "0 packages, all clean" (exit 0 in CI).
    if (/\.json$/i.test(t) && kindOf(kindPath) !== 'mcp') { try { JSON.parse(text); } catch (e) { console.error(`first-seen: could not parse ${t} (${String(e.message).slice(0, 80)})`); process.exit(3); } }
    if (kindOf(kindPath) === 'mcp') {
      for (const sv of mcpServers(text)) {
        if (sv.name) items.push({ ecosystem: sv.ecosystem, name: sv.name, version: sv.version || null, manifest: t });
        if (sv.issues?.length && !opt.json) console.log(`⚠️ MCP server "${sv.server}" (${t}): ${sv.issues.join('; ')}`);
      }
      continue;
    }
    // GitHub Actions workflows: `uses:` references run with the repository's secrets (tj-actions/changed-files). They are
    // judged by rules, not downloaded: known compromised releases, look-alike owners, third-party tags not pinned to a SHA.
    if (kindOf(kindPath) === 'actions') {
      const refs = actionRefs(text);
      for (const a of refs) {
        const sev = a.issues.some(x => x.severity === 'block') ? 'block' : a.issues.length ? 'warn' : 'pass';
        const [repo, tag = ''] = a.ref.split('@');
        actionResults.push({ ecosystem: 'actions', name: repo, version: tag, decision: sev, headline: a.issues.map(x => x.why).join('; ') || (a.pinned ? 'pinned to a commit SHA' : 'trusted owner'), file: t, line: a.line });
      }
      if (!refs.length && !opt.json) console.error(`first-seen: no uses: references found in ${t}`);
      continue;
    }
    const before = items.length;
    for (const p of changedPackages(kindPath, '', text)) items.push({ ...p, manifest: t });
    if (items.length === before && text.trim() && !opt.json) console.error(`first-seen: no packages found in ${t}`);
  } else if (existsSync(t)) { console.error(`first-seen: don't know how to read ${t}`); process.exit(3); }
  else items.push(parseSpec(t));
}

// npm install guard: resolve the full dependency tree first without running anything (--package-lock-only
// --ignore-scripts), so new transitive dependencies are checked too, then put package.json and the lockfile back.
if (guardCmd && guardCmd[0] === 'npm' && /^(install|i|add)$/.test(guardCmd[1] || '') && existsSync('package.json') && !opt.dry) {
  const { spawnSync } = await import('node:child_process');
  const { writeFileSync, rmSync } = await import('node:fs');
  const pj = readFileSync('package.json', 'utf8'), lock = existsSync('package-lock.json') ? readFileSync('package-lock.json', 'utf8') : null;
  const res = spawnSync('npm', [...guardCmd.slice(1), '--package-lock-only', '--ignore-scripts', '--no-audit', '--no-fund'], { encoding: 'utf8', shell: process.platform === 'win32' });
  try {
    if (res.status === 0 && existsSync('package-lock.json')) {
      // The packages named on the command line are checked at the version npm resolved (`debug@^2` installs 2.6.9,
      // not the latest 4.x that a range lookup returns: security review 19 Dec), the rest of the new tree as well.
      const named = new Map(items.map(i => [`${i.ecosystem}:${i.name}`, i]));
      const extra = [];
      for (const p of changedPackages('package-lock.json', lock || '', readFileSync('package-lock.json', 'utf8'))) {
        const it = named.get(`${p.ecosystem}:${p.name}`);
        if (!it) extra.push(p);
        else if (p.version && it.version !== p.version && !it.resolved) { it.requested = it.version; it.version = p.version; it.resolved = true; }
      }
      if (extra.length && !opt.json) console.error(`first-seen: the install adds ${extra.length} more package(s) to the dependency tree; checking them too.`);
      items.push(...extra);
      opt.treeChecked = true;
    }
  } finally {
    writeFileSync('package.json', pj);
    if (lock != null) writeFileSync('package-lock.json', lock); else rmSync('package-lock.json', { force: true });
  }
}

// Never send internal names: a scope mapped to a private registry in .npmrc ('@scope:registry=') stays local (same rule as the agent guard).
function privateScope(name) {
  if (!name.startsWith('@')) return false;
  const scope = name.split('/')[0].replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  for (const f of [join(process.cwd(), '.npmrc'), join(homedir(), '.npmrc')]) {
    try { if (new RegExp(`^\\s*${scope}:registry\\s*=`, 'm').test(readFileSync(f, 'utf8'))) return true; } catch { /* no file */ }
  }
  return false;
}

/** Hosted AI review for a suspicious package (public First Seen check: Claude via Forge LLM, cached per version, daily caps). */
async function hosted(r) {
  if (opt.offline || chat || opt.blind || !r.version || (r.ecosystem === 'npm' && privateScope(r.name)) || !['npm', 'pypi', 'crates', 'rubygems', 'openvsx', 'huggingface'].includes(r.ecosystem)) return null;
  const q = new URLSearchParams({ op: 'check', eco: r.ecosystem, name: r.name, version: r.version });
  try {
    const res = await fetch(`${CHECK_URL}?${q}`, { signal: AbortSignal.timeout(30000) });
    if (!res.ok) return null;
    const h = await res.json();
    return h && h.decision && h.ai_reviewed ? h : null;
  } catch { return null; }
}

let feed = null;
// --blind: as if the package were brand new, so neither OSV nor the network feed counts (G7xHp2Qv/GRAFT rescan, 19 Dec:
// one revision still showed the network's provisional block). --offline (also FIRST_SEEN_ONLINE=0) only turns off the hosted
// AI review, which sends package names; the feed is a plain download that names nothing and carries the confirmed-malware
// blocks, so it stays on (OSV and the registries are still asked too).
if (!opt.blind) try { const r = await fetch(FEED_URL, { signal: AbortSignal.timeout(8000) }); if (r.ok) feed = await r.json(); } catch { /* offline: static tiers still run */ }
const chat = opt.llama ? llamaChat(opt.llama, { model: opt.model }) : null;
const ICON = { block: '\u26d4', warn: '\u26a0\ufe0f', pass: '\u2705', error: '\u2753' };
const RANK = { pass: 0, warn: 1, block: 2, error: 3 };
let worst = 'pass';
const out = [];
// Lockfiles have hundreds of entries: check several at once (a local model judges one at a time), print in input order.
const CONCURRENCY = chat ? 1 : Math.max(1, Number(process.env.FIRST_SEEN_CONCURRENCY) || 8);
const quiet = items.length > 5 && !opt.verbose; // long lists: show only findings, then one summary line
const progress = n => { if (quiet && process.stderr.isTTY && !opt.json) process.stderr.write(`\r\x1b[2Kfirst-seen: ${n}/${items.length} checked…`); };
async function checkOne(it) {
  const r = await scanPackage(it, { chat, skipOsv: opt.blind }).catch(e => ({ ...it, decision: 'error', error: String(e?.message || e).slice(0, 200) }));
  const h = r.decision === 'warn' ? await hosted(r) : null;
  if (h) {
    r.hosted = { decision: h.decision, headline: h.headline, evidence: h.evidence, checked_at: h.checked_at };
    r.decision = h.decision === 'block' ? 'block' : h.decision === 'pass' ? 'pass' : 'warn';
    r.headline = `${h.decision === 'pass' ? 'AI review found no malware' : h.headline} (Claude, hosted First Seen check)`;
    r.verdict = { evidence: (h.evidence || []).map(e => ({ path: e.file, from: e.line, why: e.why })) };
  }
  const hit = feedLookup(feed, r.ecosystem, r.name, r.version || r.requested); // removed malware has no registry version, but the feed still knows it
  const net = networkDecision(hit);
  if (net && stricter(r.decision, net) !== r.decision) { r.decision = net; r.headline = netHeadline(hit); }
  return r;
}
const results = new Array(items.length);
let next = 0, done = 0;
await Promise.all(Array.from({ length: Math.min(CONCURRENCY, items.length) }, async () => {
  while (next < items.length) { const i = next++; results[i] = await checkOne(items[i]); progress(++done); }
}));
if (quiet && process.stderr.isTTY && !opt.json) process.stderr.write('\r\x1b[2K');
for (const r of results) {
  if (RANK[r.decision] > RANK[worst]) worst = r.decision;
  out.push(r);
  if (opt.json || (quiet && r.decision === 'pass')) continue;
  // A pass can still carry notes (e.g. "new maintainer on a popular package"). Listed under "no red flags" they read like
  // red flags (judge walk 19 Dec), so a pass shows them only with --verbose, marked as notes.
  const notes = r.decision === 'pass' && !r.verdict ? (r.signals || []) : [];
  const warnWhy = chat || opt.offline ? 'suspicious signals' : opt.blind ? 'suspicious signals (--blind skips the hosted AI review: add --ollama <model> for a local one)' : 'suspicious signals (hosted AI review unavailable: add --ollama <model> for a local one)';
  console.log(`${ICON[r.decision] || ''} ${r.decision.toUpperCase().padEnd(5)} ${r.ecosystem}:${r.name}@${r.version || r.requested}  ${r.headline || r.error || (r.decision === 'pass' ? (notes.length && !opt.verbose ? `no red flags (${notes.length} note${notes.length > 1 ? 's' : ''}, --verbose shows ${notes.length > 1 ? 'them' : 'it'})` : 'no red flags') : r.decision === 'warn' ? warnWhy : '')}`);
  for (const e of (r.verdict?.evidence || []).slice(0, 3)) console.log(`      ${e.path}:${e.from}  ${e.why}`);
  if (notes.length) { if (opt.verbose) for (const s of notes.slice(0, 3)) console.log(`      note: ${s}`); }
  else if (!r.verdict) {
    // Without an AI verdict, the strongest evidence is a STRONG rule in code that runs: show it with its file and line first.
    // Snippets are the package's own text: strip control characters so it cannot write escape sequences to the terminal.
    const clean = t => String(t).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g, ' ').slice(0, 160);
    const strong = new Set(r.strongRules || []), seen = new Set();
    const hits = (r.ruleHits || []).filter(h => strong.has(h.rule) && !seen.has(h.rule) && seen.add(h.rule)).slice(0, 3);
    for (const h of hits) console.log(`      ${clean(h.path)}:${h.line}  ${clean(h.snippet || h.rule)} [${h.rule}]`);
    for (const s of (r.signals || []).slice(0, 3 - hits.length)) console.log(`      - ${s}`);
  }
}
for (const a of actionResults) {
  if (RANK[a.decision] > RANK[worst]) worst = a.decision;
  if (opt.json || (quiet && a.decision === 'pass')) continue;
  console.log(`${ICON[a.decision] || ''} ${a.decision.toUpperCase().padEnd(5)} action ${a.name}@${a.version}  ${a.headline}`);
  if (a.decision !== 'pass') console.log(`      ${a.file}:${a.line}`);
}
if (quiet && !opt.json) {
  const n = d => out.filter(r => r.decision === d).length;
  console.log(`${n('block') || n('warn') || n('error') ? '\n' : ''}${ICON.pass} ${n('pass')} of ${out.length} packages clean${n('block') ? `, ${n('block')} blocked` : ''}${n('warn') ? `, ${n('warn')} suspicious` : ''}${n('error') ? `, ${n('error')} could not be checked` : ''}. --verbose lists every package.`);
}
if (opt.sarif) {
  const { writeFileSync } = await import('node:fs');
  const { resolve } = await import('node:path');
  if (targets.some(t => resolve(t) === resolve(opt.sarif))) { console.error(`first-seen: not writing SARIF over the input file ${opt.sarif}`); process.exit(3); }
  writeFileSync(opt.sarif, JSON.stringify(toSarif(out, items), null, 2) + '\n');
  if (!opt.json) console.log(`first-seen: SARIF written to ${opt.sarif}`);
}
if (opt.json) console.log(JSON.stringify([...out, ...actionResults], null, 2));
else if (!chat) {
  const left = out.some(r => r.decision === 'warn' && !r.hosted && r.version); // a missing version needs no AI review
  console.log(`\n${opt.offline ? 'Offline: static tiers only.' : opt.blind && left ? 'Blind mode: OSV, the network feed and the hosted AI review (which would use them) are skipped.' : left ? 'The hosted AI review was not available for every suspicious package (daily limit or offline).' : out.some(r => r.hosted) ? 'Suspicious packages were reviewed by Claude through the hosted First Seen check (only name and version were sent).' : 'No package needed an AI review.'} --ollama <model> or --llama <url> runs the AI judge on your own machine.${feed || opt.blind ? '' : ' (First Seen feed unreachable)'}`);
}
// GitHub Actions: a readable summary on the run page (any CI: exit code 2 fails the job on malware).
if (process.env.GITHUB_STEP_SUMMARY) {
  const { appendFileSync } = await import('node:fs');
  const bad = [...out, ...actionResults].filter(r => r.decision !== 'pass');
  const md = [`### ${worst === 'block' ? '\u26d4 First Seen blocked a dependency' : worst === 'warn' ? '\u26a0\ufe0f First Seen: suspicious dependency' : '\u2705 First Seen: no malware'} (${out.length + actionResults.length} checked)`, ''];
  if (bad.length) {
    md.push('| Package | Result | Why |', '|---|---|---|');
    for (const r of bad) md.push(`| \`${r.ecosystem}:${r.name}@${r.version || r.requested}\` | ${r.decision} | ${String(r.headline || r.error || (r.signals || [])[0] || '').replace(/\|/g, '\\|').replace(/\n/g, ' ')} |`);
  }
  try { appendFileSync(process.env.GITHUB_STEP_SUMMARY, md.join('\n') + '\n'); } catch { /* not writable */ }
}
if (!guardCmd) process.exit(RANK[worst]);
if (worst === 'error') { console.error('first-seen: could not check every package; not installing (use --force to install anyway).'); if (!opt.force) process.exit(3); }
if ((worst === 'block' || (worst === 'warn' && opt.strict)) && !opt.force) {
  console.error(`\nfirst-seen: not running \`${guardCmd.join(' ')}\` because a package was ${worst === 'block' ? 'blocked' : 'flagged (--strict)'}. Use --force to install anyway.`);
  process.exit(RANK[worst]);
}
if (worst === 'warn' && !opt.force && process.stdin.isTTY) {
  const { createInterface } = await import('node:readline/promises');
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  const a = (await rl.question('\nfirst-seen: a package looks suspicious. Install anyway? [y/N] ')).trim().toLowerCase(); rl.close();
  if (a !== 'y' && a !== 'yes') process.exit(1);
}
if (items.length) console.log(`\nfirst-seen: ${items.length} package(s) checked, running ${guardCmd[0]}.${opt.treeChecked ? ' New dependencies of the install were checked too.' : ` Note: only the packages you named are checked, not their dependencies; check them afterwards with \`first-seen ${({ npm: 'package-lock.json', pnpm: 'pnpm-lock.yaml', yarn: 'yarn.lock', bun: 'bun.lock', uv: 'uv.lock' })[guardCmd[0]] || 'requirements.txt'}\`.`}\n`);
if (opt.dry) { console.log(`first-seen: --dry-run, would run: ${guardCmd.join(' ')}`); process.exit(0); }
const { spawnSync } = await import('node:child_process');
const run = spawnSync(guardCmd[0], guardCmd.slice(1), { stdio: 'inherit', shell: process.platform === 'win32' });
process.exit(run.status ?? 1);

/** SARIF 2.1.0 for code-scanning dashboards (GitHub, GitLab, Defender): one result per blocked or suspicious package. */
function toSarif(results, inputs) {
  const level = { block: 'error', warn: 'warning', error: 'note' };
  const rules = [
    { id: 'first-seen/malicious-package', name: 'MaliciousPackage', shortDescription: { text: 'Dependency release contains malware' }, helpUri: 'https://github.com/lb2002/first-seen-ledger', defaultConfiguration: { level: 'error' } },
    { id: 'first-seen/suspicious-package', name: 'SuspiciousPackage', shortDescription: { text: 'Dependency release shows malware signals' }, helpUri: 'https://github.com/lb2002/first-seen-ledger', defaultConfiguration: { level: 'warning' } },
    { id: 'first-seen/unchecked-package', name: 'UncheckedPackage', shortDescription: { text: 'Dependency could not be checked' }, defaultConfiguration: { level: 'note' } },
  ];
  const ruleOf = d => d === 'block' ? 0 : d === 'warn' ? 1 : 2;
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'First Seen', informationUri: 'https://github.com/lb2002/first-seen-ledger', rules } },
      results: results.map((r, i) => ({ r, src: inputs[i] })).filter(({ r }) => r.decision !== 'pass').map(({ r, src }) => {
        const id = `${r.ecosystem}:${r.name}@${r.version || r.requested}`;
        const why = [...(r.verdict?.evidence || []).slice(0, 3).map(e => `${e.path}:${e.from} ${e.why}`), ...(r.verdict ? [] : (r.signals || []).slice(0, 3))];
        return {
          ruleId: rules[ruleOf(r.decision)].id, ruleIndex: ruleOf(r.decision), level: level[r.decision] || 'note',
          message: { text: `${id}: ${r.headline || r.error || 'suspicious signals'}${why.length ? '\n' + why.join('\n') : ''}` },
          locations: [{ physicalLocation: { artifactLocation: { uri: (src?.manifest || 'package.json').replace(/\\/g, '/') } } }],
          partialFingerprints: { package: id },
        };
      }),
    }],
  };
}
