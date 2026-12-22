// Keeps the engine's known campaign infrastructure current between releases: every hour the monitor reads the newest
// OSV malicious-package advisories (modified_id.csv is sorted newest first, so a 256 KB range is enough) and adds their
// indicators. New ones are saved in <dir>/iocs-extra.json and loaded again on start.
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { iocsFromAdvisory, addKnownIocs, knownIocsBuilt } from '../src/engine/triage/iocs.js';

const ECOS = ['npm', 'PyPI', 'crates.io', 'RubyGems'];
const BASE = 'https://storage.googleapis.com/osv-vulnerabilities';

export function loadExtraIocs(dir) {
  const p = join(dir, 'iocs-extra.json');
  if (!existsSync(p)) return { since: null, entries: [] };
  try { const s = JSON.parse(readFileSync(p, 'utf8')); addKnownIocs(s.entries || []); return s; } catch { return { since: null, entries: [] }; }
}

/** Reads advisories modified since the last run (first run: since the bundled list was built). Returns new indicators. */
export async function refreshIocs(dir, state = loadExtraIocs(dir), { fetchImpl = fetch, now = new Date() } = {}) {
  const since = state.since || knownIocsBuilt() || new Date(now - 24 * 3600e3).toISOString();
  const fresh = [];
  for (const eco of ECOS) {
    const r = await fetchImpl(`${BASE}/${encodeURIComponent(eco)}/modified_id.csv`, { headers: { range: 'bytes=0-262143' }, signal: AbortSignal.timeout(30e3) });
    if (!r.ok && r.status !== 206) throw new Error(`${eco} modified_id.csv: HTTP ${r.status}`);
    const lines = (await r.text()).split('\n');
    const ids = [];
    for (const l of lines) { const [t, id] = l.split(','); if (!id || !t) continue; if (t <= since) break; if (id.startsWith('MAL-')) ids.push(id.trim()); }
    for (let i = 0; i < ids.length; i += 8) {
      const docs = await Promise.all(ids.slice(i, i + 8).map(id => fetchImpl(`${BASE}/${encodeURIComponent(eco)}/${id}.json`, { signal: AbortSignal.timeout(30e3) }).then(x => x.ok ? x.json() : null).catch(() => null)));
      for (const d of docs) if (d && !d.withdrawn) for (const [kind, value] of iocsFromAdvisory(d)) fresh.push([kind, value, d.id]);
    }
  }
  const added = addKnownIocs(fresh);
  const known = new Set(state.entries.map(e => e[0] + '\t' + e[1]));
  for (const e of fresh) if (!known.has(e[0] + '\t' + e[1])) { state.entries.push(e); known.add(e[0] + '\t' + e[1]); }
  state.since = now.toISOString();
  writeFileSync(join(dir, 'iocs-extra.json'), JSON.stringify(state));
  return { added, advisoriesSince: since, total: state.entries.length };
}
