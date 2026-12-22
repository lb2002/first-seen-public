import { getJson, getBuffer } from './http.js';
import { readTarGz, readZip } from '../files.js';

export const PYPI = 'https://pypi.org/pypi';
export const normalize = n => n.toLowerCase().replace(/[-_.]+/g, '-');

// bust: add a throw-away query so a CDN-cached 404 for a brand-new name is not served again (retries only).
export async function project(name, version, { bust } = {}) {
  const url = version ? `${PYPI}/${normalize(name)}/${encodeURIComponent(version)}/json` : `${PYPI}/${normalize(name)}/json`;
  return getJson(bust ? `${url}?cb=${Date.now()}` : url);
}

export function versionInfo(all, version) {
  const info = all.info || {};
  const v = version || info.version;
  const releases = all.releases || {};
  const files = releases[v] || all.urls || [];
  const times = Object.entries(releases).map(([ver, fs]) => [ver, fs.map(f => new Date(f.upload_time_iso_8601)).sort((a, b) => a - b)[0]]).filter(([, t]) => t).sort((a, b) => a[1] - b[1]);
  const idx = times.findIndex(([ver]) => ver === v);
  const sdist = files.find(f => f.packagetype === 'sdist');
  const wheel = files.find(f => f.packagetype === 'bdist_wheel');
  return {
    ecosystem: 'pypi', name: info.name || all.name, version: v,
    publishedAt: idx >= 0 ? times[idx][1] : null,
    createdAt: times.length ? times[0][1] : null,
    previousVersion: idx > 0 ? times[idx - 1][0] : null,
    hasRepository: !!(info.project_urls && Object.values(info.project_urls).some(u => /github|gitlab|bitbucket|codeberg/.test(u))) || /github|gitlab/.test(info.home_page || ''),
    sdistOnly: !!sdist && !wheel,
    dependencies: (info.requires_dist || []).map(r => [r.split(/[ ;<>=!~[(]/)[0], r]),
    addedDependencies: [],
    archive: sdist || wheel || files[0] || null,
    versionCount: Object.keys(releases).length,
    yanked: !!files.length && files.every(f => f.yanked),
    summary: info.summary || '',
    author: info.author || info.author_email || '',
  };
}

export async function fetchFiles(info) {
  const a = info.archive;
  if (!a) return null;
  const buf = await getBuffer(a.url);
  if (a.filename.endsWith('.whl') || a.filename.endsWith('.zip')) return readZip(buf, { stripFirst: a.filename.endsWith('.zip') });
  return readTarGz(buf);
}
