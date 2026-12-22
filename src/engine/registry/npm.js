import { getJson, getBuffer, exists } from './http.js';
import { readTarGz } from '../files.js';

export const REGISTRY = 'https://registry.npmjs.org';
export const SECURITY_HOLDER = '0.0.1-security';
// npm sometimes re-holds a name with 0.0.2-security, 0.0.3-security… (crossenv, babelcli): any 0.0.N-security is a holder.
export const isHolder = v => /^0\.0\.\d+-security$/.test(String(v || ''));
export const STAGE_PLACEHOLDER = '0.0.0-stage';
const enc = n => n.startsWith('@') ? '@' + encodeURIComponent(n.slice(1)) : encodeURIComponent(n);

/** bust: any string, sent as ?rev= so the CDN cannot answer from an older cached copy (the monitor uses the feed's rev). */
export async function packument(name, { bust } = {}) { return getJson(`${REGISTRY}/${enc(name)}${bust ? `?rev=${encodeURIComponent(bust)}` : ''}`); }

/** Registry facts about one version, compared with the version published before it. */
export function versionInfo(p, version) {
  const versions = p.versions || {};
  const v = versions[version] || versions[p['dist-tags']?.latest];
  if (!v) return null;
  const times = p.time || {};
  const ordered = Object.keys(versions).filter(x => times[x]).sort((a, b) => new Date(times[a]) - new Date(times[b]));
  const idx = ordered.indexOf(v.version);
  const prev = idx > 0 ? versions[ordered[idx - 1]] : null;
  const hooks = v => Object.keys(v?.scripts || {}).filter(k => ['preinstall', 'install', 'postinstall'].includes(k));
  const deps = v => Object.keys({ ...(v?.dependencies || {}), ...(v?.optionalDependencies || {}) });
  return {
    ecosystem: 'npm', name: p.name, version: v.version,
    publishedAt: times[v.version] ? new Date(times[v.version]) : null,
    createdAt: times.created ? new Date(times.created) : null,
    reRegistered: reRegistered(p),
    installScripts: hooks(v), installHookAdded: hooks(v).length > 0 && prev && hooks(prev).length === 0,
    gypfile: !!v.gypfile, bin: typeof v.bin === 'object' && v.bin ? Object.keys(v.bin) : (v.bin ? [p.name] : []),
    hasRepository: !!v.repository,
    publisher: v._npmUser?.name || null, previousPublisher: prev?._npmUser?.name || null,
    maintainers: (v.maintainers || []).map(m => m.name), previousMaintainers: (prev?.maintainers || []).map(m => m.name),
    previousVersion: prev?.version || null,
    dependencies: Object.entries({ ...(v.dependencies || {}), ...(v.optionalDependencies || {}) }),
    optionalDependencies: Object.keys(v.optionalDependencies || {}),
    addedDependencies: prev ? deps(v).filter(d => !deps(prev).includes(d)) : [],
    tarball: v.dist?.tarball, unpackedSize: v.dist?.unpackedSize || null,
    takenDown: takenDown(p, v.version),
    versionCount: Object.keys(versions).length,
    orgNames: orgNames(prev || v),
  };
}

/** The name was deleted and registered again: the registry still lists release times older than its own creation date
 *  (create-shopnex-app, 17 Dec: 14 releases from 2025/26 gone, name created again, 3.56.5 continued the numbering and
 *  stole npm tokens). Anyone whose lockfile or range still points at the name gets the new owner's code. */
export function reRegistered(p) {
  const times = p.time || {}, created = Date.parse(times.created || '');
  if (!Number.isFinite(created)) return null;
  const older = Object.entries(times).filter(([k, t]) => !['created', 'modified', 'unpublished'].includes(k) && typeof t === 'string' && Date.parse(t) < created - 864e5).map(([k, t]) => [k, t]);
  if (!older.length) return null;
  older.sort((a, b) => Date.parse(a[1]) - Date.parse(b[1]));
  return { since: older[0][1], last: older[older.length - 1][0], count: older.length };
}

/** Did npm take this version down? A security holder that is the latest tag, or that came after this version, means yes.
 *  Not: a holder from before this version (the name was squatted once, then given to a real owner: tslib had one in
 *  2016), and not npm's staged-publishing placeholder 0.0.0-stage, which legitimate publishers have too
 *  (@atlaskit/flag-client, first-seen) unless nothing else is left. */
export function takenDown(p, version) {
  const versions = p.versions || {}, times = p.time || {}, latest = p['dist-tags']?.latest;
  if (isHolder(latest) || isHolder(version)) return true;
  const holders = Object.keys(versions).filter(isHolder);
  const real = Object.keys(versions).filter(x => !isHolder(x) && x !== STAGE_PLACEHOLDER);
  if (!real.length && (holders.length || versions[STAGE_PLACEHOLDER])) return true;
  if (holders.length) {
    // Taken down after this version was published (the holder came later): this version is the removed one.
    const held = Math.max(...holders.map(h => Date.parse(times[h] || '')));
    const mine = Date.parse(times[version] || '');
    if (!Number.isFinite(held) || !Number.isFinite(mine) || held > mine) return true;
  }
  return false;
}

const MAILHOSTS = /^(gmail|googlemail|outlook|hotmail|live|yahoo|icloud|me|proton|protonmail|qq|163|126|gmx|web|mail|yandex|aol|zoho|hey|fastmail)$/;
/** Names the publisher already owned in the release before this one: repo owner, maintainer names, company mail domain.
 *  Taken from the previous release so a hijacker cannot vouch for a new scope by editing this one. */
export function orgNames(v) {
  const out = new Set();
  const repo = typeof v?.repository === 'string' ? v.repository : v?.repository?.url || '';
  const m = /(?:github\.com|gitlab\.com|bitbucket\.org)[/:]([\w.-]+)\//i.exec(repo) || /^(?:github:)?([\w.-]+)\/[\w.-]+$/.exec(repo);
  if (m) out.add(m[1].toLowerCase());
  for (const x of v?.maintainers || []) {
    if (x.name) out.add(String(x.name).toLowerCase());
    const d = /@([\w-]+)\.[\w.]+$/.exec(x.email || '')?.[1]?.toLowerCase();
    if (d && !MAILHOSTS.test(d)) out.add(d);
  }
  return [...out];
}

export async function fetchFiles(info) { return readTarGz(await getBuffer(info.tarball)); }

/** true: public can read it; false: missing or replaced by npm's security holder; null: no answer. */
export async function readable(name) {
  try {
    const r = await exists(`${REGISTRY}/${enc(name)}`);
    if (r === false) return false;
    if (r === null) return null;
    // npm replaces malware with a security holder; older version entries can stay listed but their tarballs are gone.
    if (isHolder(r['dist-tags']?.latest)) return false;
    const vs = Object.keys(r.versions || {});
    return vs.some(v => !isHolder(v) && v !== STAGE_PLACEHOLDER);
  } catch { return null; }
}

/** Public packages a scope (org or user) owns. The org listing is exact; the search index lags and misses scopes. */
const SCOPE_CACHE = new Map();
export async function scopePublicCount(scope) {
  if (SCOPE_CACHE.has(scope)) return SCOPE_CACHE.get(scope);
  const n = await scopeLookup(scope);
  if (n != null) SCOPE_CACHE.set(scope, n);
  return n;
}
async function scopeLookup(scope) {
  for (let a = 0; a < 3; a++) {
    try {
      const d = await getJson(`${REGISTRY}/-/org/${encodeURIComponent(scope)}/package`);
      if (d && !d.error) return Object.keys(d).filter(n => n.startsWith(`@${scope}/`)).length;
      if (d?.error && /not found/i.test(d.error)) return 0;
      if (d === null) return 0;
    } catch { /* npm answers 429 quickly on this listing: back off */ }
    await new Promise(r => setTimeout(r, 4000 * 2 ** a));
  }
  return null;
}

export async function createdAt(name) {
  try { const p = await packument(name); if (!p) return 'missing'; return p.time?.created ? new Date(p.time.created) : null; } catch { return null; }
}
