// crates.io (Rust). Install-time code is build.rs (cargo runs it on every build) and proc-macro crates (run inside the compiler).
import { getJson, getBuffer } from './http.js';
import { readTarGz } from '../files.js';

export const API = 'https://crates.io/api/v1/crates';
export const STATIC = 'https://static.crates.io/crates';
export const LABEL = 'crates.io';
// crates.io's crawler policy asks every client for a descriptive User-Agent.
export const HEADERS = { 'user-agent': 'first-seen/0.1 (package malware scanner; Atlassian Forge app "First Seen")' };
/** crates.io treats '-' and '_' and letter case as the same name. */
export const normalize = n => String(n).toLowerCase().replace(/_/g, '-');

export async function project(name) { return getJson(`${API}/${encodeURIComponent(name)}`, { headers: HEADERS }); }
export const hasVersion = (doc, v) => !!doc?.versions?.some(x => x.num === v);

export function versionInfo(doc, version) {
  const crate = doc?.crate || {};
  const versions = [...(doc?.versions || [])].filter(v => v.created_at).sort((a, b) => new Date(a.created_at) - new Date(b.created_at));
  const wanted = version || crate.max_stable_version || crate.default_version || crate.newest_version || crate.max_version;
  const v = versions.find(x => x.num === wanted) || versions.filter(x => !x.yanked).at(-1) || versions.at(-1);
  if (!v) return null;
  const idx = versions.indexOf(v);
  const prev = idx > 0 ? versions[idx - 1] : null;
  const name = v.crate || crate.name;
  const repo = v.repository || crate.repository || '';
  return {
    ecosystem: 'crates', name, version: v.num,
    publishedAt: new Date(v.created_at),
    createdAt: crate.created_at ? new Date(crate.created_at) : new Date(versions[0].created_at),
    previousVersion: prev?.num || null,
    publisher: v.published_by?.login || null, previousPublisher: prev?.published_by?.login || null,
    hasRepository: /github|gitlab|bitbucket|codeberg|sr\.ht/.test(repo),
    dependencies: [], addedDependencies: [],
    yanked: !!v.yanked,
    binNames: v.bin_names || [],
    crateSize: v.crate_size || null,
    checksum: v.checksum || null,
    versionCount: versions.length,
    summary: crate.description || v.description || '',
    download: `${STATIC}/${encodeURIComponent(name)}/${encodeURIComponent(name)}-${encodeURIComponent(v.num)}.crate`,
  };
}

/** A .crate is a .tar.gz with one root folder "<name>-<version>/". */
export async function fetchFiles(info) {
  if (!info?.download) return null;
  return readTarGz(await getBuffer(info.download, { headers: HEADERS }));
}
