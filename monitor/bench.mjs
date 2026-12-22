// Daily live benchmark: every malware advisory OSV published in the window is an outside, held-out label. For each
// affected version we ask what the monitor did: flagged before OSV, flagged after, seen and passed (a real miss), already
// removed by the registry when we fetched it, dropped from a full queue, or never seen (feed gap or published before our
// logs). Plus ledger precision (confirmed / retracted / open) and speed. Written to the public ledger as bench.json and
// appended to bench-history.json, so judges can see the numbers move day by day.
import { existsSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { OSV_ECOSYSTEM } from '../src/engine/registry/osv.js';

const GCS = 'https://storage.googleapis.com/osv-vulnerabilities';
const DAY = 86400e3;
const median = a => { if (!a.length) return null; const s = [...a].sort((x, y) => x - y), m = s.length >> 1; return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2; };
const ts = s => (s ? Date.parse(s) : NaN);

/**
 * Origins that cover this version. An advisory often grows: 1.0.0 is imported at 14:11, 1.0.1 is added by a later
 * origin at 15:37. A version's times must come from the origins that list it, or a release uploaded after the first
 * import would get a negative lead. Origins without a versions list count for every version (older records).
 */
export function originsFor(v, version) {
  const all = v?.database_specific?.['malicious-packages-origins'] || [];
  if (version == null) return { origins: all, versionKnown: true };
  const own = all.filter(o => !Array.isArray(o.versions) || o.versions.includes(version));
  return { origins: own, versionKnown: own.length > 0 || !all.length };
}
/** Earliest time the advisory existed anywhere OSV says (published, or an origin's modified_time when OSV backdates). */
export function osvTime(v, version) {
  const { origins, versionKnown } = originsFor(v, version);
  // "published" belongs to the advisory as a whole: use it only when no origin tells us when this version came in.
  const useAdvisoryPublished = version == null || !origins.some(o => o.modified_time);
  const t = [...(useAdvisoryPublished || !versionKnown ? [ts(v?.published)] : []), ...origins.map(o => ts(o.modified_time))].filter(Number.isFinite);
  return t.length ? new Date(Math.min(...t)).toISOString() : null;
}
/** When the advisory first became visible in OSV for this version (first import of an origin that lists it), for the "public" lead. */
export function osvImport(v, version) {
  const { origins } = originsFor(v, version);
  const t = origins.map(o => ts(o.import_time)).filter(Number.isFinite);
  return t.length ? new Date(Math.min(...t)).toISOString() : (v?.published || null);
}

/** Index scanned-<day>.jsonl rows by eco:name@version (last decision wins; 'removed'/'dropped'/'noinfo' kept as is). */
export function scannedIndex(dataDir, days) {
  const idx = new Map(); let firstLogAt = null;
  for (const day of days) {
    const file = join(dataDir, `scanned-${day}.jsonl`);
    if (!existsSync(file)) continue;
    for (const line of readFileSync(file, 'utf8').split('\n')) {
      if (!line) continue;
      let r; try { r = JSON.parse(line); } catch { continue; }
      if (!r.k) continue;
      if (!firstLogAt || r.at < firstLogAt) firstLogAt = r.at;
      const prev = idx.get(r.k);
      // a real decision beats skip/noinfo/dropped seen earlier for the same release
      if (!prev || !['skip', 'noinfo', 'dropped'].includes(r.d) || ['skip', 'noinfo', 'dropped'].includes(prev.d)) idx.set(r.k, r);
    }
  }
  return { idx, firstLogAt };
}

/**
 * Classify one affected version. flag: the monitor's state.flags entry for it (or null); row: its scanned-log row.
 * Returns one of flagged_before | flagged_after | retracted | passed | removed | dropped | skipped | not_seen.
 */
export function classify({ flag, row, osvAt }) {
  if (flag && !flag.retracted) return Date.parse(flag.at) <= Date.parse(osvAt) ? 'flagged_before' : 'flagged_after';
  if (flag?.retracted) return 'retracted';
  if (!row) return 'not_seen';
  if (row.d === 'removed' || row.d === 'noinfo') return 'removed';
  if (row.d === 'dropped') return 'dropped';
  if (row.d === 'skip') return 'skipped';
  return 'passed';
}

async function getJson(url, fetchFn, ms = 20000) {
  const r = await fetchFn(url, { signal: AbortSignal.timeout(ms) });
  if (!r.ok) throw new Error(`${url}: HTTP ${r.status}`);
  return r.json();
}

export async function runBench({ dataDir, flags, now = new Date(), windowDays = 7, fetchFn = fetch, log = console.log } = {}) {
  const from = new Date(now - windowDays * DAY), to = new Date(now - 3600e3); // the last hour is left for OSV to settle
  const days = Array.from({ length: windowDays + 2 }, (_, i) => new Date(now - (windowDays + 1 - i) * DAY).toISOString().slice(0, 10));
  const { idx, firstLogAt } = scannedIndex(dataDir, days);
  const byKey = new Map(Object.values(flags || {}).map(f => [`${f.eco}:${f.name}@${f.version}`, f]));
  const cacheDir = join(dataDir, 'bench-osv'); mkdirSync(cacheDir, { recursive: true });
  const rows = [], errors = [];
  let advisories = 0, rangeOnly = 0;
  for (const [eco, osvEco] of Object.entries(OSV_ECOSYSTEM)) {
    let csv;
    try { const r = await fetchFn(`${GCS}/${encodeURIComponent(osvEco)}/modified_id.csv`, { signal: AbortSignal.timeout(60000) }); if (!r.ok) throw new Error(`HTTP ${r.status}`); csv = await r.text(); }
    catch (e) { errors.push(`${osvEco} index: ${e.message}`); continue; }
    // modified >= window start is a superset of published-in-window; the file is sorted newest first
    const ids = [];
    for (const line of csv.split('\n')) { const [mod, id] = line.split(','); if (!id) continue; if (mod < from.toISOString()) break; if (id.startsWith('MAL-')) ids.push(id.trim()); }
    for (const id of ids) {
      const cache = join(cacheDir, `${eco}-${id}.json`);
      let v;
      try { v = existsSync(cache) ? JSON.parse(readFileSync(cache, 'utf8')) : await getJson(`${GCS}/${encodeURIComponent(osvEco)}/${id}.json`, fetchFn); }
      catch (e) { errors.push(`${id}: ${e.message}`); continue; }
      writeFileSync(cache, JSON.stringify(v));
      const advAt = osvTime(v);
      if (!advAt || Date.parse(advAt) < +from || Date.parse(advAt) > +to) continue;
      advisories++;
      for (const a of v.affected || []) {
        if (a.package?.ecosystem !== osvEco) continue;
        const versions = a.versions || [];
        if (!versions.length) { rangeOnly++; continue; }
        for (const version of versions) {
          const key = `${eco}:${a.package.name}@${version}`;
          const osvAt = osvTime(v, version) || advAt;
          const flag = byKey.get(key) || null, row = idx.get(key) || null;
          const kind = classify({ flag, row, osvAt });
          rows.push({ id, key, kind, osvAt, publicAt: osvImport(v, version), flaggedAt: flag?.at || null, seenAt: row?.at || null, decision: row?.d || null, triage: row?.ts ?? null, rules: row?.rl || [] });
        }
      }
    }
  }
  const count = k => rows.filter(r => r.kind === k).length;
  const covered = rows.filter(r => r.kind !== 'not_seen');
  const flaggedBefore = rows.filter(r => r.kind === 'flagged_before');
  const leadMin = flaggedBefore.map(r => (Date.parse(r.osvAt) - Date.parse(r.flaggedAt)) / 60e3);
  const leadPublicMin = flaggedBefore.map(r => (Date.parse(r.publicAt) - Date.parse(r.flaggedAt)) / 60e3);
  // ledger precision over flags raised in the window: confirmed = OSV says malware, retracted = we said false alarm
  const wf = Object.values(flags || {}).filter(f => Date.parse(f.at) >= +from);
  const ledger = { flagged: wf.length, confirmed: wf.filter(f => f.confirmed).length, retracted: wf.filter(f => f.retracted).length };
  ledger.open = ledger.flagged - ledger.confirmed - ledger.retracted;
  ledger.precisionDecided = ledger.confirmed + ledger.retracted ? Math.round(ledger.confirmed / (ledger.confirmed + ledger.retracted) * 1000) / 10 : null;
  const out = {
    at: now.toISOString(), window: { from: from.toISOString(), to: to.toISOString(), logsFrom: firstLogAt },
    osv: { advisories, versions: rows.length, rangeOnly, errors: errors.slice(0, 20) },
    outcome: { flagged_before: count('flagged_before'), flagged_after: count('flagged_after'), passed: count('passed'), retracted: count('retracted'), removed_before_fetch: count('removed'), dropped: count('dropped'), skipped: count('skipped'), not_seen: count('not_seen') },
    // recall over releases we actually got to analyse (seen with a verdict): the honest "did the engine catch it" number
    recallSeen: (() => { const n = flaggedBefore.length + count('flagged_after') + count('passed') + count('retracted'); return n ? Math.round((flaggedBefore.length + count('flagged_after')) / n * 1000) / 10 : null; })(),
    coverage: rows.length ? Math.round(covered.length / rows.length * 1000) / 10 : null,
    // primary: vs when the advisory became publicly visible in OSV; secondary: vs OSV published (backdated to e.g. OpenSSF analysis)
    leadMinutes: { vsPublicMedian: median(leadPublicMin), vsOsvMedian: median(leadMin), n: leadMin.length },
    ledger,
    misses: rows.filter(r => r.kind === 'passed' || r.kind === 'retracted').slice(0, 50),
    notSeen: rows.filter(r => r.kind === 'not_seen').map(r => r.key).slice(0, 100),
    note: 'OSV malware advisories are outside labels the engine was not tuned on that day. not_seen includes versions published before the logs start or removed within seconds; the npm feed only lists packages, not unpublished versions.',
  };
  log(`bench: ${advisories} advisories, ${rows.length} versions, flagged before OSV ${out.outcome.flagged_before}, passed ${out.outcome.passed}, not seen ${out.outcome.not_seen}, ledger ${ledger.confirmed}/${ledger.retracted}/${ledger.open} (confirmed/retracted/open)`);
  return out;
}

/** Write bench.json and append a compact line to bench-history.json (one entry per UTC day, last run wins). */
export function writeBench(ledgerDir, b) {
  writeFileSync(join(ledgerDir, 'bench.json'), JSON.stringify(b, null, 1));
  const hp = join(ledgerDir, 'bench-history.json');
  let h = []; try { h = JSON.parse(readFileSync(hp, 'utf8')); } catch {}
  const day = b.at.slice(0, 10);
  h = h.filter(x => x.day !== day);
  h.push({ day, ...b.outcome, recallSeen: b.recallSeen, coverage: b.coverage, leadVsPublicMin: b.leadMinutes.vsPublicMedian, leadVsOsvMin: b.leadMinutes.vsOsvMedian, ledger: b.ledger });
  writeFileSync(hp, JSON.stringify(h.slice(-120), null, 1));
}
