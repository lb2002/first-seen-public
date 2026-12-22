// Evidence bundle: short, line-numbered, text-only view of a package (ported from Gatekeeper's bundle.py).
// Every excerpt has an ID; the model must cite excerpt lines, and validate.js rejects citations that do not exist.
import { CODE_EXT, STRONG } from '../triage/content.js';

export const MAX_CHARS = 8000;
const CONTEXT = 8, MAX_LINE = 240, MINIFIED = 1000, FILL_CHUNK = 2500, MIN_EXCERPT = 600;
const MANIFEST_KEYS = ['name', 'version', 'main', 'bin', 'scripts', 'gypfile', 'dependencies', 'optionalDependencies', 'peerDependencies', 'repository', 'files'];
const clip = (l, n = MAX_LINE) => l.length <= n ? l : l.slice(0, n) + ` …[+${l.length - n} chars]`;

// A file name is package data too: a name with a newline could add a fake "registry signals: verified …" line to the
// header the judge reads as scanner facts (security review 19 Dec). Shown escaped; citations still use the real path.
const showPath = p => JSON.stringify(String(p)).slice(1, -1).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, '?');
export function render(ex) {
  const body = ex.lines.map((l, i) => `${String(ex.firstLine + i).padStart(4)}| ${l}`).join('\n');
  return `[${ex.id}] ${showPath(ex.path)}${ex.note ? ` (${ex.note})` : ''} (lines ${ex.firstLine}-${ex.firstLine + ex.lines.length - 1})\n${body}`;
}
export function renderBundle(b) { return [b.header.join('\n'), ...b.excerpts.map(render)].filter(Boolean).join('\n\n'); }

function windows(lines, total) {
  const spans = [];
  for (const ln of [...new Set(lines)].sort((a, b) => a - b)) {
    const s = Math.max(1, ln - CONTEXT), e = Math.min(total, ln + CONTEXT);
    if (spans.length && s <= spans.at(-1)[1] + 1) spans.at(-1)[1] = Math.max(spans.at(-1)[1], e); else spans.push([s, e]);
  }
  return spans;
}

function manifestLines(pkg) {
  const raw = pkg.text('package.json');
  if (raw) {
    try {
      const m = JSON.parse(raw);
      // Dependency lists one per line would eat the budget (nx: 120 lines); keep them on one line each, scripts stay readable.
      return ['{', ...MANIFEST_KEYS.filter(k => k in m).map(k => `  "${k}": ${/ependencies$/.test(k) ? JSON.stringify(m[k]) : JSON.stringify(m[k], null, 2).replace(/\n/g, '\n  ')},`), '}'].join('\n').split('\n');
    }
    catch { return raw.split('\n').slice(0, 40); }
  }
  for (const p of ['setup.py', 'pyproject.toml', 'PKG-INFO', 'Cargo.toml', 'GEM-METADATA.yml', 'extension/package.json']) { const t = pkg.text(p); if (t) return t.split('\n').slice(0, 60); }
  return ['(no manifest)'];
}

export function buildBundle({ name, version, ecosystem }, pkg, content, metaReasons = [], extraSignals = [], diffExcerpts = [], maxChars = MAX_CHARS) {
  const b = { package: name, version, ecosystem, header: [], excerpts: [] };
  b.header.push(`package: ${ecosystem}:${name}@${version}`);
  const sig = [...metaReasons, ...extraSignals];
  if (sig.length) b.header.push('registry signals: ' + sig.join('; '));
  const listing = [...pkg.sizes.entries()].sort((a, b) => b[1] - a[1]).slice(0, 25);
  b.header.push('files (largest first): ' + listing.map(([p, n]) => `${showPath(p)} (${n}B)`).join(', '));
  if (content.hits.length) b.header.push('static rule hits: ' + content.rules.sort().join(', '));
  let used = b.header.join('\n').length, counter = 0;
  const add = (path, firstLine, lines, { clipAt = MAX_LINE, note = '', kind = 'code' } = {}) => {
    const ex = { id: `E${counter + 1}`, path, firstLine, lines: lines.map(l => clip(l, clipAt)), note, kind };
    const size = render(ex).length + 2;
    if (used + size > maxChars) return false;
    counter++; b.excerpts.push(ex); used += size; return true;
  };
  if (add(pkg.has('package.json') ? 'package.json' : 'manifest', 1, manifestLines(pkg), { note: 'selected fields', kind: 'manifest', clipAt: 1200 })) {
    // The excerpt is a selection numbered from 1; remember where each shown line really is, so a cited "package.json:5"
    // matches the file a reader opens (presentation review 19 Dec: the preinstall hook is on line 7 of the real file).
    const raw = pkg.text('package.json');
    if (raw) {
      const norm = l => String(l).trim().replace(/,$/, '');
      const real = raw.split('\n').map(norm);
      const ex = b.excerpts[b.excerpts.length - 1];
      ex.realLines = ex.lines.map(l => { const n = norm(l); if (n.length < 4) return null; const i = real.indexOf(n); return i >= 0 ? i + 1 : null; });
    }
  }
  for (const [path, lines] of diffExcerpts) add(path, 1, lines, { note: 'added vs previous version', kind: 'diff' });

  const byPath = new Map();
  for (const h of content.hits) { if (!byPath.has(h.path)) byPath.set(h.path, []); byPath.get(h.path).push(h.line); }
  // package.json is already shown as the manifest excerpt
  // A rule that saw text the normal excerpts cannot show (the end of a clipped bundle) hands the judge that text itself.
  for (const h of content.hits) if (typeof h.context === 'string') add(h.path, 1, h.context.split('\n').slice(0, 12), { clipAt: 1300, note: `${h.rule}: the code around the match` });
  const install = new Set(content.installFiles || []);
  // Files with a hard-fact hit first: generic hits (network_call, child_process) in a big library used up the budget before
  // the one line that matters (supunfernando-vip-baileys 0.0.11, 19 Dec: newsletter.js:222 auto-follow never shown; the
  // local judge said benign 0.9 and Claude 0.4 "the follow code itself wasn't shown", OSV MAL-2026-22076).
  const strongPaths = content.hits.filter(h => STRONG.has(h.rule)).map(h => h.path);
  const ordered = [...new Set([...strongPaths, ...content.focusFiles, ...byPath.keys()])].filter(p => p !== 'package.json');
  const shown = new Map();
  for (const path of ordered) {
    const text = pkg.text(path); if (text == null) continue;
    const all = text.split('\n');
    if (all.slice(0, 50).some(l => l.length > MINIFIED)) {
      const hl = [...new Set(byPath.get(path) || [])].sort((a, b) => a - b);
      if (!hl.length) { add(path, 1, [(all[0] || '').slice(0, 200)], { note: `minified: ${all.length} lines, no rule hits; start shown` }); continue; }
      for (const ln of hl.slice(0, 4)) {
        const line = all[ln - 1] || '';
        // Hard-fact hits first, each in its own excerpt: joined with generic hits on the same minified line and clipped at
        // MIN_EXCERPT, the remote_command window (request -> decode -> exec) never reached the judge (among-eth, 18 Dec).
        const here = content.hits.filter(h => h.path === path && h.line === ln);
        const strongHere = here.filter(h => STRONG.has(h.rule));
        for (const h of strongHere) add(path, ln, [line.slice(Math.max(0, h.col - 200), h.col + 300)], { clipAt: MIN_EXCERPT, note: `minified, ${h.rule} match in line ${ln}` });
        const snips = here.filter(h => !STRONG.has(h.rule)).map(h => line.slice(Math.max(0, h.col - 200), h.col + 300));
        if (strongHere.length && !snips.length) continue;
        if (!add(path, ln, [[...new Set(snips)].join(' … ') || line.slice(0, 400)], { clipAt: MIN_EXCERPT, note: `minified, excerpt of line ${ln}` })) break;
      }
      continue;
    }
    // A match past the clip column (code pushed right with spaces) would be cut out of the window below: show the
    // match itself as its own excerpt first (security review 19 Dec).
    for (const h of content.hits.filter(h => h.path === path && h.col > MAX_LINE - 40).slice(0, 3)) {
      const line = all[h.line - 1] || '';
      add(path, h.line, [`…[${Math.max(0, h.col - 120)} chars] ` + line.slice(Math.max(0, h.col - 120), h.col + 200)], { clipAt: 420, note: `${h.rule} match at column ${h.col}` });
    }
    const spans = windows(byPath.get(path) || [], all.length);
    for (const [s, e] of spans.length ? spans : [[1, Math.min(all.length, 2 * CONTEXT + 1)]]) {
      let end = e;
      // Code that runs at install time must reach the judge even when the budget is tight: shrink the window instead of dropping it.
      while (!add(path, s, all.slice(s - 1, end))) { if (!install.has(path) || end - s < 3) { end = -1; break; } end = s + Math.floor((end - s) / 2); }
      if (end < 0) break;
      shown.set(path, end);
    }
  }
  // Fill: malware often triggers no rule, so spend what is left on unseen code, largest files first.
  const others = pkg.paths().filter(p => p !== 'package.json' && CODE_EXT.test(p) && !/\.d\.[mc]?ts$/.test(p) && !byPath.has(p)).sort((a, c) => (pkg.sizes.get(c) || 0) - (pkg.sizes.get(a) || 0));
  for (const path of [...new Set([...content.focusFiles.filter(p => !byPath.has(p) && p !== 'package.json'), ...others])]) {
    if (maxChars - used < 400) break;
    const text = pkg.text(path); if (!text) continue;
    const all = text.split('\n'); const start = (shown.get(path) || 0) + 1;
    if (start > all.length) continue;
    const budget = Math.min(FILL_CHUNK, maxChars - used - 120);
    if (all.slice(start - 1, start + 49).some(l => l.length > MINIFIED)) { if (!shown.has(path)) add(path, start, [all[start - 1].slice(0, budget - 60)], { clipAt: budget, note: 'minified, start of the file' }); continue; }
    const chunk = []; let size = 0;
    for (const l of all.slice(start - 1)) { const c = clip(l); if (size + c.length + 7 > budget) break; chunk.push(c); size += c.length + 7; }
    if (chunk.length) add(path, start, chunk, { note: shown.has(path) ? 'more code' : '' });
  }
  return b;
}

const RISKY_ADD = /require\(|import\(|child_process|\bexec|spawn|https?[.:]|fetch\(|eval\(|Function\(|Buffer\.from|process\.env|\.npmrc|\.ssh|subprocess|os\.system|urllib|socket|base64|preinstall|postinstall|Command::new|reqwest|TcpStream|Net::HTTP|open-uri|IO\.popen|Open3|ENV\.to_h|env::vars/;

/** Lines added in code files compared with the previous version: hijacked releases hide one change in a big library. */
export function diffExcerpts(pkg, prev, maxFiles = 3, maxLines = 40) {
  if (!prev) return [];
  const out = [];
  const code = pkg.paths().filter(p => CODE_EXT.test(p) || p === 'package.json' || /setup\.py$/.test(p));
  const changed = code.map(p => {
    const now = pkg.text(p) || ''; const before = prev.text(p);
    if (before === now) return null;
    const old = new Set((before || '').split('\n'));
    const added = now.split('\n').filter(l => !old.has(l) && l.trim());
    if (!added.length) return null;
    const risky = added.filter(l => RISKY_ADD.test(l)).length;
    return [p + (before == null ? ' (new file)' : ''), added.slice(0, maxLines), added.length, risky];
  }).filter(Boolean).filter(c => c[3] > 0 || c[2] >= 3)
    // risky additions first, then the smallest change (one line hidden in a big library)
    .sort((a, b) => (b[3] > 0) - (a[3] > 0) || a[2] - b[2]);
  for (const [p, lines] of changed.slice(0, maxFiles)) out.push([p, lines]);
  return out;
}
