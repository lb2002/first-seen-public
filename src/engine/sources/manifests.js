// Which package versions does a change introduce? Parses the files a pull request touches.
const NPM_FILES = /(^|\/)package\.json$/;
const PY_REQ = /(^|\/)(requirements[^/]*\.txt|constraints\.txt)$/;
const PYPROJECT = /(^|\/)pyproject\.toml$/;
const MCP_FILES = /(^|\/)(\.?mcp\.json|mcp_servers?\.json|claude_desktop_config\.json|\.cursor\/mcp\.json|\.vscode\/mcp\.json|\.mcp\/[^/]+\.json)$/;
const WORKFLOWS = /(^|\/)\.github\/workflows\/[^/]+\.ya?ml$|(^|\/)action\.ya?ml$/;
const LOCKFILE = /(^|\/)(package-lock|npm-shrinkwrap)\.json$/;
const YARN_LOCK = /(^|\/)yarn\.lock$/;
const PNPM_LOCK = /(^|\/)pnpm-lock\.ya?ml$/;
const BUN_LOCK = /(^|\/)bun\.lock$/;
const PY_LOCK = /(^|\/)(poetry\.lock|uv\.lock|pdm\.lock)$/;
const PIPFILE_LOCK = /(^|\/)Pipfile\.lock$/;
const CARGO = /(^|\/)Cargo\.toml$/;
const CARGO_LOCK = /(^|\/)Cargo\.lock$/;
const GEMFILE = /(^|\/)(Gemfile|gems\.rb)$/;
const GEMFILE_LOCK = /(^|\/)(Gemfile\.lock|gems\.locked)$/;
const VSCODE_EXT = /(^|\/)\.vscode\/extensions\.json$/;

export function kindOf(path) {
  if (MCP_FILES.test(path)) return 'mcp';
  if (LOCKFILE.test(path)) return 'npm-lock';
  if (YARN_LOCK.test(path)) return 'yarn-lock';
  if (PNPM_LOCK.test(path)) return 'pnpm-lock';
  if (BUN_LOCK.test(path)) return 'bun-lock';
  if (PY_LOCK.test(path)) return 'py-lock';
  if (PIPFILE_LOCK.test(path)) return 'pipfile-lock';
  if (NPM_FILES.test(path)) return 'npm';
  if (PY_REQ.test(path)) return 'pypi-req';
  if (PYPROJECT.test(path)) return 'pyproject';
  if (WORKFLOWS.test(path)) return 'actions';
  if (CARGO.test(path)) return 'cargo';
  if (CARGO_LOCK.test(path)) return 'cargo-lock';
  if (GEMFILE.test(path)) return 'gemfile';
  if (GEMFILE_LOCK.test(path)) return 'gemfile-lock';
  if (VSCODE_EXT.test(path)) return 'vscode-extensions';
  return null;
}

function npmDeps(text) {
  try { const j = JSON.parse(text); return Object.assign({}, j.dependencies, j.devDependencies, j.optionalDependencies, j.peerDependencies); } catch { return {}; }
}
const exact = spec => /^\d+\.\d+\.\d+(-[\w.]+)?$/.test(String(spec).replace(/^[=v]/, '')) ? String(spec).replace(/^[=v]/, '') : null;

function pyReqs(text) {
  const out = {};
  for (let line of (text || '').split('\n')) {
    line = line.replace(/#.*/, '').trim();
    if (!line || line.startsWith('-')) continue;
    if (/^[^;]*\s@\s*\S+:\/\//.test(line) || /^(git\+|https?:|file:|\.{0,2}\/)/.test(line)) continue; // direct URL / path: not from PyPI
    const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(===?\s*([\w.!+-]+))?/.exec(line);
    if (m) out[m[1].toLowerCase()] = m[3] || '';
  }
  return out;
}
function pyproject(text) {
  // PEP 621 [project] dependencies / [project.optional-dependencies] / [dependency-groups] / [build-system] requires
  // (arrays of PEP 508 strings), and Poetry tables ([tool.poetry.dependencies], [tool.poetry.group.*.dependencies]).
  // Any other `key = "value"` (build-backend, target-version, addopts …) is NOT a package (first-time-user review 19 Dec).
  const out = {};
  const req = str => {
    const m = /^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(===?\s*([\w.!+-]+))?([^;]*)/.exec(str);
    if (m && !/^\s*@/.test(m[4] || '')) out[m[1].toLowerCase()] ||= m[3] || '';
  };
  let section = '';
  const lines = (text || '').split('\n');
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].replace(/\s+#.*$/, '');
    const sec = /^\s*\[([^\]]+)\]\s*$/.exec(line);
    if (sec) { section = sec[1].trim(); continue; }
    const arrayKey = /^\s*([A-Za-z0-9_.-]+|"[^"]+")\s*=\s*\[/.exec(line);
    const inArraySection = (section === 'project' && arrayKey && /^(dependencies)$/.test(arrayKey[1]))
      || (section === 'build-system' && arrayKey?.[1] === 'requires')
      || ((section === 'project.optional-dependencies' || section === 'dependency-groups') && arrayKey);
    if (inArraySection) {
      // Collect the whole array (it may span lines); strings may contain ']' as in "uvicorn[standard]>=0.30".
      let body = line.slice(line.indexOf('[') + 1), j = i;
      const closed = b => { let q = null; for (const c of b) { if (q) { if (c === q) q = null; } else if (c === '"' || c === "'") q = c; else if (c === ']') return true; } return false; };
      while (!closed(body) && j + 1 < lines.length) body += '\n' + lines[++j].replace(/\s+#.*$/, '');
      i = j;
      for (const m of body.matchAll(/"([^"]*)"|'([^']*)'/g)) req(m[1] ?? m[2]);
      continue;
    }
    if (/^tool\.poetry\.(?:dev-)?dependencies$|^tool\.poetry\.group\.[^.]+\.dependencies$/.test(section)) {
      const kv = /^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*=\s*(.+)$/.exec(line);
      if (!kv || kv[1].toLowerCase() === 'python') continue;
      const v = kv[2].trim();
      if (/^\{/.test(v) && /\b(path|git|url)\s*=/.test(v)) continue; // not from PyPI
      const ver = /^["']([^"']+)["']/.exec(v)?.[1] ?? /version\s*=\s*["']([^"']+)["']/.exec(v)?.[1] ?? '';
      out[kv[1].toLowerCase()] ||= exact(ver.replace(/^==?/, '')) || '';
    }
  }
  return out;
}

/** Cargo.toml: [dependencies], [dev-dependencies], [build-dependencies], [target.*.dependencies] and [workspace.dependencies] tables.
 *  name -> exact version ("=1.2.3") or '' for a range. path/git dependencies are not on crates.io and are skipped. */
export function cargoDeps(text) {
  const out = {};
  let inDeps = false, inline = null;
  for (const raw of (text || '').split('\n')) {
    const line = raw.replace(/\s+#.*$/, '').trim();
    const sec = /^\[([^\]]+)\]$/.exec(line);
    if (sec) {
      const t = sec[1].trim();
      const m = /^(?:workspace\.|target\.[^\]]+?\.)?(?:dev-|build-)?dependencies(?:\.([A-Za-z0-9_-]+))?$/.exec(t);
      inDeps = !!m && !m[1]; inline = m?.[1] ? { name: m[1], body: '' } : null;
      if (inline) out[inline.name] = '';
      continue;
    }
    if (inline) {
      // [dependencies.foo] table form
      if (/^(path|git)\s*=/.test(line)) delete out[inline.name];
      else { const v = /^version\s*=\s*"([^"]+)"/.exec(line); if (v && inline.name in out) out[inline.name] = cargoExact(v[1]); }
      if (/^package\s*=\s*"([^"]+)"/.test(line) && inline.name in out) { const real = /"([^"]+)"/.exec(line)[1]; out[real] = out[inline.name]; delete out[inline.name]; inline.name = real; }
      continue;
    }
    if (!inDeps || !line) continue;
    const m = /^([A-Za-z0-9_-]+)\s*=\s*(.+)$/.exec(line);
    if (!m) continue;
    const val = m[2].trim();
    if (val.startsWith('"')) { out[m[1]] = cargoExact(/^"([^"]*)"/.exec(val)?.[1] || ''); continue; }
    if (val.startsWith('{')) {
      if (/\b(path|git)\s*=/.test(val) && !/\bversion\s*=/.test(val)) continue;
      if (/\bworkspace\s*=\s*true/.test(val)) continue;
      const name = /\bpackage\s*=\s*"([^"]+)"/.exec(val)?.[1] || m[1];
      out[name] = cargoExact(/\bversion\s*=\s*"([^"]+)"/.exec(val)?.[1] || '');
    }
  }
  return out;
}
const cargoExact = spec => { const m = /^=\s*(\d+\.\d+\.\d+(?:-[\w.]+)?)$/.exec(String(spec).trim()); return m ? m[1] : ''; };

/** Cargo.lock: registry packages only (local workspace crates have no source). */
export function cargoLock(text) {
  const out = {};
  for (const block of (text || '').split(/^\[\[package\]\]\s*$/m).slice(1)) {
    const name = /^name\s*=\s*"([^"]+)"/m.exec(block)?.[1];
    const version = /^version\s*=\s*"([^"]+)"/m.exec(block)?.[1];
    const source = /^source\s*=\s*"([^"]+)"/m.exec(block)?.[1] || '';
    if (name && version && /^(registry|sparse)\+/.test(source) && /crates\.io/.test(source)) out[`${name}@${version}`] = { name, version };
  }
  return out;
}

/** Gemfile: gem 'name', '1.2.3' / '= 1.2.3' is exact; ranges give ''. path:/git:/github: gems are skipped. */
export function gemfileDeps(text) {
  const out = {};
  for (const raw of (text || '').split('\n')) {
    const line = raw.replace(/#.*$/, '').trim();
    const m = /^gem\s*\(?\s*['"]([A-Za-z0-9_.-]+)['"]\s*(.*)$/.exec(line);
    if (!m) continue;
    if (/\b(path|git|github|gitlab|bitbucket)\s*(?::|=>)/.test(m[2])) continue;
    const reqs = [...m[2].matchAll(/['"]([^'"]+)['"]/g)].map(x => x[1].trim()).filter(r => /^[=~<>!]*\s*\d/.test(r));
    const ex = reqs.length === 1 && /^(?:=\s*)?(\d+(?:\.[\w]+)*)$/.exec(reqs[0]);
    out[m[1]] = ex ? ex[1] : '';
  }
  return out;
}

/** Gemfile.lock: the GEM section's specs (4-space indent; 6-space lines are their dependencies). Platform suffixes are dropped. */
export function gemfileLock(text) {
  const out = {};
  let inGem = false, inSpecs = false;
  for (const line of (text || '').split('\n')) {
    if (/^\S/.test(line)) { inGem = line.trim() === 'GEM'; inSpecs = false; continue; }
    if (!inGem) continue;
    if (/^ {2}specs:\s*$/.test(line)) { inSpecs = true; continue; }
    if (/^ {2}\S/.test(line)) { inSpecs = false; continue; }
    const m = inSpecs && /^ {4}([A-Za-z0-9_.-]+) \(([^)]+)\)\s*$/.exec(line);
    if (m) { const version = m[2].replace(/-(?:x86|x64|arm|aarch64|universal|java|mingw|mswin|darwin|linux|musl)[\w.-]*$/, ''); out[`${m[1]}@${version}`] = { name: m[1], version }; }
  }
  return out;
}

/** .vscode/extensions.json (JSON with comments): recommended extension ids. */
export function vscodeRecommendations(text) {
  try {
    const clean = String(text || '').replace(/("(?:\\.|[^"\\])*")|\/\/[^\n]*|\/\*[\s\S]*?\*\//g, (m, str) => str || '').replace(/,(\s*[\]}])/g, '$1');
    const j = JSON.parse(clean || '{}');
    return (Array.isArray(j.recommendations) ? j.recommendations : []).filter(x => typeof x === 'string' && /^[\w-]+\.[\w.-]+$/.test(x)).map(x => x.toLowerCase());
  } catch { return []; }
}

// ---- Lockfiles: each returns { "name@version": { name, version } } for registry packages only.
// Workspace members, links, git/file/url sources and patches are skipped (they are not on the registry).
const NOT_REGISTRY = /^(git\+|git:|github:|file:|link:|workspace:|portal:|patch:|https?:\/\/(codeload\.github\.com|github\.com|gitlab\.com|bitbucket\.org)\/)/;
const put = (out, name, version) => { if (name && version && /^\d/.test(version)) out[`${name}@${version}`] = { name, version }; return out; };

/** package-lock.json / npm-shrinkwrap.json (v2/v3 "packages", v1 "dependencies"). Aliases use the real name. */
export function npmLock(text) {
  const out = {};
  let j; try { j = JSON.parse(text || '{}'); } catch { return out; }
  for (const [k, v] of Object.entries(j.packages || {})) {
    if (!k.includes('node_modules/') || !v || v.link || v.inBundle) continue;
    if (v.resolved && NOT_REGISTRY.test(v.resolved)) continue;
    put(out, v.name || k.replace(/^.*node_modules\//, ''), v.version);
  }
  if (!j.packages) (function walk(deps) {
    for (const [n, v] of Object.entries(deps || {})) {
      if (!v || v.bundled) continue;
      const alias = /^npm:(.+)@([^@]+)$/.exec(v.version || '');
      if (alias) put(out, alias[1], alias[2]);
      else if (!NOT_REGISTRY.test(v.version || '') && !(v.resolved && NOT_REGISTRY.test(v.resolved))) put(out, n, v.version);
      walk(v.dependencies);
    }
  })(j.dependencies);
  return out;
}

/** yarn.lock, classic (v1) and Berry (v2+). */
export function yarnLock(text) {
  const out = {};
  for (const block of String(text || '').split(/\r?\n(?=\S)/)) {
    const head = /^("?[^\n]+?"?):\s*$/m.exec(block.split('\n')[0]);
    if (!head || head[1].startsWith('#') || head[1] === '__metadata') continue;
    const version = /^\s+version:?\s+"?([^"\s]+)"?/m.exec(block)?.[1];
    const resolution = /^\s+resolution:\s+"?([^"\n]+?)"?\s*$/m.exec(block)?.[1];
    if (resolution) { // Berry: "name@npm:1.2.3"
      const m = /^(@?[^@]+)@npm:(\d[^#]*)$/.exec(resolution);
      if (m) put(out, m[1], m[2]);
      continue;
    }
    const resolved = /^\s+resolved\s+"([^"]+)"/m.exec(block)?.[1] || '';
    if (resolved && NOT_REGISTRY.test(resolved)) continue;
    const spec = head[1].split(',')[0].trim().replace(/^"|"$/g, '');
    const alias = /^@?[^@]+@npm:(@?[^@]+)@/.exec(spec);
    put(out, alias ? alias[1] : /^(@?[^@]+)@/.exec(spec)?.[1], version);
  }
  return out;
}

/** pnpm-lock.yaml v5 (/name/1.2.3), v6 (/name@1.2.3) and v9 (name@1.2.3) "packages:" keys; peer suffixes dropped. */
export function pnpmLock(text) {
  const out = {};
  let inPk = false;
  for (const line of String(text || '').split(/\r?\n/)) {
    if (/^\S/.test(line)) { inPk = /^packages:\s*$/.test(line); continue; }
    if (!inPk) continue;
    const k = /^ {2}['"]?([^'"\s][^'"]*?)['"]?:\s*$/.exec(line)?.[1];
    if (!k) continue;
    const key = k.replace(/^\//, '').replace(/\(.*$/, '');
    const v6 = /^(@[^/@]+\/[^/@]+|[^/@]+)@(\d[^_]*)$/.exec(key);
    if (v6) { put(out, v6[1], v6[2]); continue; }
    const v5 = /^(@[^/]+\/[^/]+|[^@/][^/]*)\/(\d[^/_]*)(?:_.*)?$/.exec(key);
    if (v5) put(out, v5[1], v5[2]);
  }
  return out;
}

/** bun.lock (JSONC): "packages": { "alias": ["name@1.2.3", "", {...}, "sha512-..."] }. */
export function bunLock(text) {
  const out = {};
  let j;
  try { j = JSON.parse(String(text || '{}').replace(/("(?:\\.|[^"\\])*")|\/\/[^\n]*|\/\*[\s\S]*?\*\//g, (m, str) => str || '').replace(/,(\s*[\]}])/g, '$1')); } catch { return out; }
  for (const v of Object.values(j.packages || {})) {
    const m = Array.isArray(v) && typeof v[0] === 'string' && /^(@?[^@]+)@(\d[^@]*)$/.exec(v[0]);
    if (m) put(out, m[1], m[2]);
  }
  return out;
}

/** poetry.lock, uv.lock, pdm.lock ([[package]] name/version); skips git, path, url and editable sources. */
export function pyLock(text) {
  const out = {};
  for (const block of String(text || '').split(/^\[\[package\]\]\s*$/m).slice(1)) {
    const body = block.split(/^\[\[(?!package\.)/m)[0];
    const name = /^name\s*=\s*"([^"]+)"/m.exec(body)?.[1];
    const version = /^version\s*=\s*"([^"]+)"/m.exec(body)?.[1];
    const src = /^source\s*=\s*\{([^}]*)\}/m.exec(body)?.[1] || '';
    const poetrySrc = /^\[package\.source\][\s\S]*?^type\s*=\s*"([^"]+)"/m.exec(body)?.[1];
    if (/\b(git|path|url|editable|virtual|directory)\s*=/.test(src) || (poetrySrc && poetrySrc !== 'legacy')) continue;
    if (/^editable\s*=\s*true/m.test(body)) continue;
    put(out, name?.toLowerCase(), version);
  }
  return out;
}

/** Pipfile.lock: default + develop with "==" pins; git/path/editable entries skipped. */
export function pipfileLock(text) {
  const out = {};
  let j; try { j = JSON.parse(text || '{}'); } catch { return out; }
  for (const sec of [j.default, j.develop]) for (const [n, v] of Object.entries(sec || {})) {
    if (!v || v.git || v.path || v.editable || v.file) continue;
    const m = /^===?\s*(\S+)$/.exec(v.version || '');
    if (m) put(out, n.toLowerCase(), m[1]);
  }
  return out;
}

const LOCKS = { 'npm-lock': ['npm', npmLock], 'yarn-lock': ['npm', yarnLock], 'pnpm-lock': ['npm', pnpmLock], 'bun-lock': ['npm', bunLock], 'py-lock': ['pypi', pyLock], 'pipfile-lock': ['pypi', pipfileLock], 'cargo-lock': ['crates', cargoLock], 'gemfile-lock': ['rubygems', gemfileLock] };

// ---- Dependencies installed from somewhere other than the public registry (a URL, a git repo, an extra package index).
// First Seen cannot read those, and checking the same-named registry package instead would report the wrong code
// (security review 19 Dec: a tarball URL in package.json passed as the clean npm package). They become a Warn row.
const NPM_REMOTE = /^(https?:|git\+|git:|github:|gitlab:|bitbucket:|gist:|[\w.-]+\/[\w.-]+(#.*)?$)/;
const PUBLIC_NPM = /^https:\/\/registry\.(npmjs\.org|yarnpkg\.com)\//;
const short = s => String(s).length > 90 ? String(s).slice(0, 87) + '...' : String(s);

/** kind + text -> Map(key -> {name, why}) of dependencies that do not come from the public registry. */
export function outsideRegistry(kind, text) {
  const out = new Map();
  const add = (name, where) => out.set(`${name}|${where}`, { name, why: `installs from ${short(where)}, not from the public registry: First Seen cannot check this code` });
  if (kind === 'npm') {
    for (const [n, spec] of Object.entries(npmDeps(text || '{}'))) if (NPM_REMOTE.test(String(spec))) add(n, spec);
  } else if (kind === 'npm-lock') {
    let j; try { j = JSON.parse(text || '{}'); } catch { return out; }
    const rows = Object.entries(j.packages || {}).filter(([k, v]) => k.includes('node_modules/') && v?.resolved && !v.link && !v.inBundle);
    // A company mirror (Artifactory, Verdaccio) serves most entries; only a host that differs from the usual one stands out.
    const hosts = {}; for (const [, v] of rows) { const h = /^https?:\/\/[^/]+/.exec(v.resolved)?.[0]; if (h) hosts[h] = (hosts[h] || 0) + 1; }
    const usual = Object.entries(hosts).sort((a, b) => b[1] - a[1])[0]?.[0];
    for (const [k, v] of rows) {
      const name = v.name || k.replace(/^.*node_modules\//, '');
      if (/^(git\+|git:|github:)/.test(v.resolved) || /^https?:\/\/(codeload\.github\.com|github\.com|gitlab\.com|bitbucket\.org)\//.test(v.resolved)) add(name, v.resolved);
      else if (/^https?:/.test(v.resolved) && !PUBLIC_NPM.test(v.resolved) && !v.resolved.startsWith(usual + '/')) add(name, v.resolved);
    }
  } else if (kind === 'pypi-req') {
    for (let line of String(text || '').split('\n')) {
      line = line.replace(/\s#.*/, '').trim();
      const idx = /^(--extra-index-url|--index-url|-i|--find-links|-f)(?:\s+|=)(\S+)/.exec(line);
      if (idx) { if (!/^https:\/\/pypi\.org\/simple\/?$/.test(idx[2])) out.set(`index|${idx[2]}`, { name: idx[1], why: `adds the package index ${short(idx[2])}: a same-named package there can replace the PyPI one` }); continue; }
      const at = /^([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*@\s*(\S+:\/\/\S+)/.exec(line);
      if (at) add(at[1].toLowerCase(), at[2]);
      else if (/^(git\+|https?:\/\/)/.test(line)) add(/#egg=([\w.-]+)/.exec(line)?.[1] || 'direct URL', line);
    }
  } else if (kind === 'pyproject') {
    for (const m of String(text || '').matchAll(/["']([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*@\s*([a-z+]+:\/\/[^"';]+)["']/g)) add(m[1].toLowerCase(), m[2].trim());
    for (const m of String(text || '').matchAll(/^\s*([A-Za-z0-9][\w.-]*)\s*=\s*\{[^}\n]*\b(git|url)\s*=\s*["']([^"']+)["']/gm)) add(m[1].toLowerCase(), m[3]);
  } else if (kind === 'cargo') {
    for (const m of String(text || '').matchAll(/^\s*([A-Za-z0-9_-]+)\s*=\s*\{[^}\n]*\bgit\s*=\s*"([^"]+)"/gm)) add(m[1], m[2]);
  } else if (kind === 'gemfile') {
    for (const raw of String(text || '').split('\n')) {
      const line = raw.replace(/#.*$/, '').trim();
      const g = /^gem\s*\(?\s*['"]([\w.-]+)['"].*\b(git|github|gitlab|bitbucket)\s*(?::|=>)\s*['"]([^'"]+)['"]/.exec(line);
      if (g) add(g[1], g[2] === 'git' ? g[3] : `${g[2]}:${g[3]}`);
      const src = /^source\s*\(?\s*['"]([^'"]+)['"]/.exec(line);
      if (src && !/^https:\/\/rubygems\.org\/?$/.test(src[1])) out.set(`source|${src[1]}`, { name: 'source', why: `adds the gem source ${short(src[1])}: a same-named gem there can replace the RubyGems one` });
    }
  }
  return out;
}

/** New non-registry dependencies in one file change: [{file, name, why}] */
export function newOutsideSources(path, before, after) {
  const kind = kindOf(path);
  const a = outsideRegistry(kind, before), b = outsideRegistry(kind, after);
  return [...b].filter(([k]) => !a.has(k)).map(([, v]) => ({ file: path, ...v }));
}

/** Packages that are new or changed between two versions of one file: [{ecosystem,name,version,file,source}] */
export function changedPackages(path, before, after) {
  const kind = kindOf(path);
  const out = [];
  if (kind === 'npm') {
    const a = npmDeps(before || '{}'), b = npmDeps(after || '{}');
    for (const [n, spec] of Object.entries(b)) {
      if (a[n] === spec || /^(file|link|workspace|portal)/.test(String(spec)) || NPM_REMOTE.test(String(spec))) continue; // remote ones: outsideRegistry()
      // "foo-cjs": "npm:string-width@^4.2.0" installs string-width: check the real package, not the alias key.
      const al = /^npm:((?:@[^/@\s]+\/)?[^@\s]+)(?:@(.+))?$/.exec(String(spec));
      out.push(al ? { ecosystem: 'npm', name: al[1], version: exact(al[2] || ''), spec, alias: n, file: path, source: 'dependency' } : { ecosystem: 'npm', name: n, version: exact(spec), spec, file: path, source: 'dependency' });
    }
  } else if (LOCKS[kind]) {
    // name@version pairs that the new lockfile has and the old one did not (nested copies and aliases included).
    const [ecosystem, f] = LOCKS[kind];
    const a = f(before), b = f(after);
    for (const [k, p] of Object.entries(b)) if (!(k in a)) out.push({ ecosystem, name: p.name, version: p.version, file: path, source: 'lockfile' });
  } else if (kind === 'pypi-req' || kind === 'pyproject') {
    const f = kind === 'pyproject' ? pyproject : pyReqs;
    const a = f(before), b = f(after);
    for (const [n, v] of Object.entries(b)) if (!(n in a) || a[n] !== v) out.push({ ecosystem: 'pypi', name: n, version: v || null, file: path, source: 'dependency' });
  } else if (kind === 'cargo' || kind === 'gemfile') {
    const f = kind === 'cargo' ? cargoDeps : gemfileDeps;
    const a = f(before), b = f(after);
    for (const [n, v] of Object.entries(b)) if (!(n in a) || a[n] !== v) out.push({ ecosystem: kind === 'cargo' ? 'crates' : 'rubygems', name: n, version: v || null, file: path, source: 'dependency' });
  } else if (kind === 'vscode-extensions') {
    const a = new Set(vscodeRecommendations(before)), b = vscodeRecommendations(after);
    for (const id of b) if (!a.has(id)) out.push({ ecosystem: 'openvsx', name: id, version: null, file: path, source: 'recommended extension' });
  }
  return out;
}
