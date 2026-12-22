// A public package that loads a package nobody can read (ported from Gatekeeper's phantom.py).
// The fake-job-interview campaign ships no payload: a clean plugin requires a private scoped package that only the victim can install.
import { readable, scopePublicCount, packument } from '../registry/npm.js';
import { focusFiles, CODE_EXT } from './content.js';
import { POPULAR } from './typosquat.js';
import { getJson } from '../registry/http.js';

const SCOPED_IMPORT = /(?:\brequire\(\s*|\bfrom\s+|\bimport\(\s*|\bimport\s+)['"`](@[a-z0-9][\w.-]*\/[a-z0-9][\w.-]*)/gi;
const SCOPED = /^@[a-z0-9][\w.-]*\/[a-z0-9][\w.-]*$/i;
const ALIAS = /^npm:(@[a-z0-9][\w.-]*\/[a-z0-9][\w.-]*)/i;
const TEST_DIR = /(?:^|\/)(?:test|tests|__tests__|fixtures|examples?)\//;
const KNOWN = new Map(), SCOPES = new Map();

export function scopedImports(pkg, deps = []) {
  const found = new Map();
  for (const [name, spec] of deps) {
    const a = typeof spec === 'string' ? ALIAS.exec(spec) : null;
    const t = a ? a[1] : name;
    if (SCOPED.test(t) && !found.has(t)) found.set(t, { path: 'package.json', line: 1, text: `dependency: ${t}` });
  }
  const focus = focusFiles(pkg);
  const others = pkg.paths().filter(p => !focus.includes(p) && CODE_EXT.test(p) && !p.endsWith('.d.ts')).sort((a, b) => TEST_DIR.test(a) - TEST_DIR.test(b));
  for (const path of [...focus, ...others]) {
    const text = pkg.text(path) || '';
    for (const m of text.matchAll(SCOPED_IMPORT)) {
      if (found.size >= 400) break;
      // Usage examples in JSDoc/line comments (`* import { x } from '@core/utils'`) never run: @circle-fin, ai-shield FPs.
      if (inComment(text, m.index)) continue;
      if (!found.has(m[1])) found.set(m[1], { path, line: text.slice(0, m.index).split('\n').length, text: m[0].slice(0, 120) });
    }
  }
  return found;
}

// The match sits inside an unclosed block comment (JSDoc) or after // on its own line. An inline block comment
// before a require() still counts as code, and the MIME type star-slash-star in a string does not open a comment.
// An odd number of unescaped quotes of one kind before pos on its line: pos sits inside a string literal.
function inQuotes(text, pos) {
  const line = text.slice(text.lastIndexOf('\n', pos - 1) + 1, pos).replace(/\\./g, '');
  return ['"', "'", '`'].some(q => line.split(q).length % 2 === 0);
}
export function inComment(text, idx) {
  // Latest opener that is not inside a string literal (a backtick-quoted `dist/*` in a JSDoc line is skipped too:
  // the comment then started at an earlier opener).
  const close = text.lastIndexOf('*/', idx - 1);
  let open = text.lastIndexOf('/*', idx - 1);
  while (open > close && open >= 0 && idx - open < 4000 && inQuotes(text, open)) open = text.lastIndexOf('/*', open - 1);
  if (open >= 0 && open > close && !(close >= 0 && open === close + 1) && idx - open < 4000) return true;
  const start = text.lastIndexOf('\n', idx - 1) + 1, before = text.slice(start, idx);
  if (before.length > 400) return false;
  return /^\s*\/\//.test(before) || /(^|[\s;])\/\/[^'"`]*$/.test(before);
}

/** Code files that mention the package name: the loader the judge has to see (often not the manifest line). */
export function usedIn(pkg, name, where) {
  const files = pkg.paths().filter(p => CODE_EXT.test(p) && !p.endsWith('.d.ts') && (pkg.text(p) || '').includes(name));
  return [...new Set([...(where.path !== 'package.json' ? [where.path] : []), ...files])].slice(0, 4);
}

// Scopes that are never installed from npm: build-time virtual modules and documentation placeholders.
const VIRTUAL = /^@(vite|id|fs|react-refresh|vitejs\/virtual|nuxt\/virtual|sveltejs\/kit\/virtual|ember|glimmer\/env|embroider\/macros|acme|example|examples|my-?org|your-?org|yourorg|company|internal|org|scope|myscope|my-scope|app|src|components|lib|utils|test|tests)\//;

// Per-platform native builds (sharp, nx, esbuild, swc): optional and often published moments after the main package.
const PLATFORM = /^(@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*?-(linux|darwin|win32|freebsd|android|sunos|aix|openbsd|wasm32)(-(x64|arm64|ia32|arm|armv7|armv6|s390x|ppc64|riscv64|loong64|wasi|universal))?(-(gnu|musl|msvc|gnueabihf|eabi|androideabi))?$/;
const SHARP_LIBVIPS = /^@img\/sharp-(libvips-)?(dev-)?[a-z0-9-]+$/;
const base = n => n.replace(/^@[^/]+\//, '').split('-')[0];
/** A per-platform native build: optional, anchored platform suffix, and same scope or base name as its parent. */
export function isPlatformBuild(dep, parent, optional = []) {
  if (!optional.includes(dep)) return false;
  if (parent === 'sharp' && SHARP_LIBVIPS.test(dep)) return true;
  if (!PLATFORM.test(dep)) return false;
  const scope = n => (n.startsWith('@') ? n.split('/')[0] : null);
  return (scope(parent) && scope(parent) === scope(dep)) || base(dep) === base(parent) || dep.startsWith(`@${base(parent)}/`);
}

export async function unreadableImports(pkg, ownName, deps = [], maxLookups = 30, { installFiles = [], optional = [] } = {}) {
  const out = [];
  let lookups = 0;
  const declared = new Set(deps.map(([n, spec]) => { const a = typeof spec === 'string' ? ALIAS.exec(spec) : null; return a ? a[1] : n; }));
  const entry = focusFiles(pkg);
  const aliasKeys = new Set(deps.filter(([, spec]) => typeof spec === 'string' && /^(npm:|git|github:|gitlab:|bitbucket:|file:|link:|workspace:|https?:)/.test(spec)).map(([n]) => n));
  const ownScope = ownName.startsWith('@') ? ownName.split('/')[0] + '/' : null;
  for (const [name, where] of scopedImports(pkg, deps)) {
    if (name === ownName || POPULAR.npm.has(name) || isPlatformBuild(name, ownName, optional) || aliasKeys.has(name)) continue;
    // Virtual modules and placeholder scopes are never declared dependencies; a declared one is checked like any other.
    if (!declared.has(name) && VIRTUAL.test(name)) continue;
    // An undeclared import counts only in code that surely runs (install scripts, main, bin); elsewhere it is usually a peer, a monorepo sibling or dead code.
    if (!declared.has(name) && !installFiles.includes(where.path) && !entry.includes(where.path)) continue;
    if (!KNOWN.has(name)) {
      if (lookups++ >= maxLookups) break;
      const r = await readable(name);
      if (r !== null) KNOWN.set(name, r);
    }
    if (KNOWN.get(name) === false) {
      // A missing name inside an established public org (@node-saml has many public packages) is a typo or a removed
      // package: only that org could publish it. The fake-interview scopes hold nothing public.
      const scope = name.slice(1).split('/')[0];
      if (SCOPES.get(scope) == null) SCOPES.set(scope, await scopePublicCount(scope));
      out.push({ name, ...where, usedIn: usedIn(pkg, name, where), publicOrg: (SCOPES.get(scope) ?? 0) >= 2 });
    }
  }
  return out;
}

/** RubyGems: an added dependency whose first version is under 7 days old, or that does not exist. */
async function youngGem(name, info, now) {
  if (POPULAR.rubygems?.has(name)) return null;
  let versions;
  try { versions = await getJson(`https://rubygems.org/api/v1/versions/${encodeURIComponent(name)}.json`); } catch { return null; }
  if (!versions) return { name, ageHours: null, publicOrg: false };
  const first = versions.map(v => Date.parse(v.created_at)).filter(Number.isFinite).sort((a, b) => a - b)[0];
  if (!first || now - first > 7 * 24 * 3600e3) return null;
  const sameOwner = !!info.author && versions.some(v => v.authors && v.authors === info.author);
  return { name, ageHours: Math.round((now - first) / 3600e3), sameOwner };
}

/** Dependencies this update adds that are days old or missing: the shape of a hijacked release. */
export async function youngAdditions(info, now = new Date(), max = 12) {
  const out = [];
  const specs = new Map(info.dependencies || []);
  for (const key of (info.addedDependencies || []).slice(0, max)) {
    const spec = String(specs.get(key) ?? '');
    // npm aliases install another name; git, file, link and workspace specs are not registry names at all
    if (/^(git|github:|gitlab:|bitbucket:|file:|link:|workspace:|https?:)/.test(spec)) continue;
    const name = /^npm:(@?[^@]+)/.exec(spec)?.[1] || key;
    if (info.ecosystem === 'rubygems') { const y = await youngGem(name, info, now); if (y) out.push(y); continue; }
    if (POPULAR.npm.has(name) || isPlatformBuild(name, info.name, info.optionalDependencies || [])) continue;
    let doc = null; try { doc = await packument(name); } catch { continue; }
    const c = !doc ? 'missing' : doc.time?.created ? new Date(doc.time.created) : null;
    if (c === 'missing') {
      const scope = name.startsWith('@') ? name.slice(1).split('/')[0] : null;
      if (scope && SCOPES.get(scope) == null) SCOPES.set(scope, await scopePublicCount(scope));
      out.push({ name, ageHours: null, publicOrg: !!scope && (SCOPES.get(scope) ?? 0) >= 2 });
    }
    else if (c && now - c <= 7 * 24 * 3600e3) {
      // Published by someone who already maintained this package (an own-org SDK split): not the hijack shape,
      // where a stolen account pulls in a fresh package from the attacker's own account.
      const theirs = new Set((doc.maintainers || []).map(m => m.name));
      const sameOwner = (info.previousMaintainers || []).some(m => theirs.has(m));
      out.push({ name, ageHours: Math.round((now - c) / 3600e3), sameOwner });
    }
  }
  return out;
}
