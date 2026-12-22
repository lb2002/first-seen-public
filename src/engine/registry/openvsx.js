// Open VSX (VS Code extensions, open-vsx.org). Package name is "<namespace>.<name>".
// A .vsix is a zip; the extension's own files live under extension/. There is no install hook, but the
// activation entry (main/browser in extension/package.json) runs as soon as the editor starts when
// activationEvents is "*" or "onStartupFinished": that is the GlassWorm entry point.
import { getJson, getBuffer } from './http.js';
import { readZip } from '../files.js';

export const API = 'https://open-vsx.org/api';
export const LABEL = 'Open VSX';
export const normalize = id => String(id).toLowerCase();

export function splitId(id) {
  const s = String(id || '').trim();
  const i = s.indexOf('.');
  if (i <= 0 || i === s.length - 1) return null;
  return { namespace: s.slice(0, i), name: s.slice(i + 1) };
}
const url = (ns, n, v) => `${API}/${encodeURIComponent(ns)}/${encodeURIComponent(n)}${v ? `/${encodeURIComponent(v)}` : ''}`;
const isVersion = k => /^\d/.test(k);
/** Ascending semver-ish order; good enough to find the previous release. */
export function compareVersions(a, b) {
  const pa = a.split(/[.+-]/), pb = b.split(/[.+-]/);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] ?? '', y = pb[i] ?? '';
    const nx = /^\d+$/.test(x), ny = /^\d+$/.test(y);
    if (nx && ny && Number(x) !== Number(y)) return Number(x) - Number(y);
    if (!nx || !ny) { if (x !== y) return x === '' ? 1 : y === '' ? -1 : x < y ? -1 : 1; }
  }
  return 0;
}
const versionsOf = doc => Object.keys(doc?.allVersions || {}).filter(isVersion).sort(compareVersions);

/** {id, latest, current, oldest}: latest metadata, the requested version's metadata, and the first release (for its age). */
export async function project(id, version) {
  const p = splitId(id);
  if (!p) return null;
  const latest = await getJson(url(p.namespace, p.name));
  if (!latest || latest.error) return null;
  let current = latest;
  if (version && version !== latest.version && latest.allVersions?.[version]) current = (await getJson(url(p.namespace, p.name, version))) || latest;
  const first = versionsOf(latest)[0];
  let oldest = null;
  if (first && first !== latest.version && first !== current.version) { try { oldest = await getJson(url(p.namespace, p.name, first)); } catch { oldest = null; } }
  else oldest = first === current.version ? current : latest;
  return { id: `${latest.namespace}.${latest.name}`, latest, current, oldest };
}
export const hasVersion = (doc, v) => !!doc?.latest?.allVersions?.[v];

export function versionInfo(doc, version) {
  if (!doc?.latest?.version) return null;
  let e = !version || doc.current?.version === version ? doc.current || doc.latest : doc.latest.version === version ? doc.latest : null;
  // Another listed version (e.g. the previous release for a diff): only its download URL is predictable.
  if (!e && doc.latest.allVersions?.[version]) e = { namespace: doc.latest.namespace, name: doc.latest.name, version };
  if (!e) e = doc.current || doc.latest;
  const all = versionsOf(doc.latest);
  const idx = all.indexOf(e.version);
  const repo = typeof e.repository === 'string' ? e.repository : e.repository?.url || '';
  return {
    ecosystem: 'openvsx', name: `${e.namespace}.${e.name}`, version: e.version,
    publishedAt: e.timestamp ? new Date(e.timestamp) : null,
    createdAt: doc.oldest?.timestamp ? new Date(doc.oldest.timestamp) : null,
    previousVersion: idx > 0 ? all[idx - 1] : null,
    publisher: e.publishedBy?.loginName || null,
    verified: e.verified === true,
    hasRepository: /github|gitlab|bitbucket|codeberg|sr\.ht/.test(repo) || (!e.timestamp && !!doc.latest.repository),
    repository: repo || doc.latest.repository || '',
    dependencies: [...(e.dependencies || []), ...(e.bundledExtensions || [])].map(d => [`${d.namespace}.${d.extension}`, '*']),
    addedDependencies: [],
    preRelease: !!e.preRelease,
    downloadCount: e.downloadCount ?? null,
    summary: e.description || e.displayName || '',
    displayName: e.displayName || '',
    // homepage of this version and of the first release: an own-vendor installer counts only when both agree (a hijacked
    // release cannot move the vendor domain to the attacker's host without the first release disagreeing)
    homepage: e.homepage || '',
    firstHomepage: doc.oldest?.homepage || '',
    versionCount: all.length || 1,
    download: e.files?.download || `${url(e.namespace, e.name, e.version)}/file/${encodeURIComponent(`${e.namespace}.${e.name}-${e.version}.vsix`)}`,
  };
}

/** github.com/owner/repo (lower case, no .git), or null for anything that is not a code-host link. */
export function repoKey(u) {
  const m = String(u || '').toLowerCase().match(/(github\.com|gitlab\.com|bitbucket\.org|gitee\.com|codeberg\.org)[/:]([^/\s]+)\/([^/#?\s]+)/);
  return m ? `${m[1]}/${m[2]}/${m[3].replace(/\.git$/, '')}` : null;
}

/** Copy check: another publisher's extension with 10x the downloads (at least 20k) links the SAME source repository.
 *  Clones of Rainbow CSV, vscode-icons, CodeLLDB or GitLens keep the original's repository link while a payload is added.
 *  At most 3 searches and 6 detail lookups, and only for extensions that are not verified. Returns 'ns.name (N downloads)' or null. */
const sameTitle = (a, b) => { const n = x => String(x || '').toLowerCase().replace(/[^a-z0-9]/g, ''); return n(a).length >= 6 && n(b).includes(n(a)); }; // b (the new extension) carries a's title
export async function cloneOf(info) {
  const key = repoKey(info?.repository); const p = splitId(info?.name);
  if (!key || !p || info.verified) return null;
  const mine = info.downloadCount || 0, ns = p.namespace.toLowerCase(), owner = key.split('/')[1];
  const queries = [...new Set([info.displayName, p.name.replace(/[-_.]/g, ' '), key.split('/')[2].replace(/[-_.]|vscode/g, ' ').trim()].filter(q => q && q.length >= 3))];
  const seen = new Set(); let lookups = 0;
  for (const q of queries) {
    let s; try { s = await getJson(`${API}/-/search?query=${encodeURIComponent(q)}&size=8`); } catch { continue; }
    for (const e of s?.extensions || []) {
      if (String(e.namespace).toLowerCase() === ns || seen.has(e.url) || (e.downloadCount || 0) < Math.max(20000, 10 * mine)) continue;
      seen.add(e.url);
      // the repository belongs to the popular extension's own publisher (flutcode.flutter-extension -> github.com/Dart-Code/...)
      if (String(e.namespace).toLowerCase() === owner) return `${e.namespace}.${e.name} (${e.downloadCount} downloads)`;
      if (++lookups > 6) return null;
      let d; try { d = await getJson(e.url); } catch { continue; }
      const theirs = repoKey(typeof d?.repository === 'string' ? d.repository : d?.repository?.url);
      if (theirs === key) return `${e.namespace}.${e.name} (${e.downloadCount} downloads)`;
      // a fork of the popular extension's repository (embeddteam.embedded-cortex-debug -> github.com/<someone>/cortex-debug,
      // a fork of Marus/cortex-debug): same repository name on the same host, another owner, and the new one carries its display name
      const base = r => r?.split('/').slice(0, 1).concat(r.split('/').slice(2)).join('/');
      if (theirs && base(theirs) === base(key) && key.split('/')[2].length >= 6 && sameTitle(d?.displayName, info.displayName)) return `${e.namespace}.${e.name} (${e.downloadCount} downloads, repository forked)`;
    }
  }
  return null;
}

export async function fetchFiles(info) {
  if (!info?.download) return null;
  return readZip(await getBuffer(info.download));
}
