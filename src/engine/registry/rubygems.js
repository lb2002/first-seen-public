// RubyGems. Install-time code: native extensions (ext/**/extconf.rb, Rakefile, mkrf_conf.rb) that `gem install` runs.
import { getJson, getBuffer } from './http.js';
import { readGem } from '../files.js';

export const API = 'https://rubygems.org/api/v1';
export const DOWNLOAD = 'https://rubygems.org/gems';
export const LABEL = 'RubyGems';

/** Both documents: every version (all platforms) and the gem's current metadata. null when the gem does not exist. */
export async function project(name) {
  const n = encodeURIComponent(name);
  const versions = await getJson(`${API}/versions/${n}.json`);
  if (!versions) return null;
  const gem = await getJson(`${API}/gems/${n}.json`).catch(() => null);
  return { name: gem?.name || name, versions, gem };
}

const plain = v => !v.platform || v.platform === 'ruby';
export const hasVersion = (doc, v) => !!doc?.versions?.some(x => x.number === v);

export function versionInfo(doc, version) {
  const gem = doc?.gem || {};
  const all = (doc?.versions || []).filter(v => v.created_at);
  // One entry per version number: prefer the platform-independent ("ruby") build, which carries the source.
  const byNumber = new Map();
  for (const v of all) if (!byNumber.has(v.number) || (plain(v) && !plain(byNumber.get(v.number)))) byNumber.set(v.number, v);
  const ordered = [...byNumber.values()].sort((a, b) => new Date(a.created_at) - new Date(b.created_at));
  const wanted = version || gem.version || ordered.filter(v => !v.prerelease).at(-1)?.number;
  const v = byNumber.get(wanted) || ordered.at(-1);
  if (!v) return null;
  const idx = ordered.indexOf(v);
  const meta = { ...(gem.version === v.number ? gem.metadata : {}), ...(v.metadata || {}) };
  const urls = [meta.source_code_uri, meta.homepage_uri, gem.source_code_uri, gem.homepage_uri].filter(Boolean).join(' ');
  const deps = gem.version === v.number ? (gem.dependencies?.runtime || []) : [];
  const file = plain(v) ? `${doc.name}-${v.number}.gem` : `${doc.name}-${v.number}-${v.platform}.gem`;
  return {
    ecosystem: 'rubygems', name: doc.name, version: v.number,
    publishedAt: new Date(v.created_at),
    createdAt: ordered.length ? new Date(ordered[0].created_at) : null,
    previousVersion: idx > 0 ? ordered[idx - 1].number : null,
    // days since the release before: a long-dormant gem that suddenly ships again is how SleeperGem (Dendreo 1.1.3,
    // fastlane-plugin-run_tests_firebase_testlab 0.3.2, July 2026) hijacked releases looked
    dormantDays: idx > 0 ? Math.floor((new Date(v.created_at) - new Date(ordered[idx - 1].created_at)) / 864e5) : null,
    hasRepository: /github|gitlab|bitbucket|codeberg|sr\.ht/.test(urls),
    platform: v.platform || 'ruby',
    dependencies: deps.map(d => [d.name, d.requirements]),
    addedDependencies: [],
    author: v.authors || gem.authors || '',
    summary: v.summary || gem.info || '',
    sha256: v.sha || null,
    versionCount: byNumber.size,
    download: `${DOWNLOAD}/${encodeURIComponent(file)}`,
  };
}

/** Runtime dependencies of one version (v2 API), as [name, requirement] pairs; null when unreadable. */
export async function runtimeDeps(name, version) {
  const d = await getJson(`https://rubygems.org/api/v2/rubygems/${encodeURIComponent(name)}/versions/${encodeURIComponent(version)}.json`).catch(() => null);
  return d?.dependencies?.runtime ? d.dependencies.runtime.map(x => [x.name, x.requirements]) : null;
}

/** The release's own dependencies and the ones it adds over the release before (SleeperGem: a hijacked dormant gem
 *  that newly depends on the attacker's fresh gem). Filled in here because fetchFiles is the adapter's async step. */
export async function addDependencyDelta(info) {
  if (!info?.version) return;
  const cur = await runtimeDeps(info.name, info.version);
  if (!cur) return;
  info.dependencies = cur;
  if (!info.previousVersion) return;
  const prev = await runtimeDeps(info.name, info.previousVersion);
  if (!prev) return;
  const had = new Set(prev.map(([n]) => n));
  info.addedDependencies = cur.map(([n]) => n).filter(n => !had.has(n));
}

export async function fetchFiles(info) {
  if (!info?.download) return null;
  await addDependencyDelta(info).catch(() => {});
  return readGem(await getBuffer(info.download));
}
