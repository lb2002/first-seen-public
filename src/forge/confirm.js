// Hourly: checks whether OSV has caught up with our findings and records the lead time ("first seen" proof).
import { knownMalicious } from '../engine/index.js';
import { findings, saveFinding } from './runtime.js';

export async function run() {
  const all = await findings(200);
  // OSV sometimes moves an advisory's "published" time earlier after merging sources (it did for the pyhrev campaign),
  // so confirmations from the last 7 days are checked again and the head start is never overstated.
  const recent = f => f.confirmed && Date.now() - Date.parse(f.confirmed.published || f.confirmed.checkedAt || 0) < 7 * 864e5;
  const open = all.filter(f => (!f.confirmed || recent(f)) && f.decision !== 'pass' && !f.known?.length && !f.removedByRegistry);
  let confirmed = 0;
  for (const f of open.slice(0, 60)) {
    const hits = await knownMalicious(f.ecosystem, f.name, f.version);
    if (!hits?.length) continue;
    const published = hits.map(h => h.published).filter(Boolean).sort()[0];
    const leadHours = published ? Math.round((Date.parse(published) - Date.parse(f.firstSeenAt)) / 36e5 * 10) / 10 : null;
    // An advisory that already existed when we first saw the package is no head start (demo PRs with known malware): mark it known.
    if (leadHours == null || leadHours <= 0) { f.known = hits.map(h => h.id); delete f.confirmed; await saveFinding(f); continue; }
    if (f.confirmed && f.confirmed.published === published) continue;
    f.confirmed = { ids: hits.map(h => h.id), published, leadHours, checkedAt: new Date().toISOString() };
    await saveFinding(f); confirmed++;
  }
  return { checked: Math.min(open.length, 60), confirmed };
}
