// Publish-history and account signals ("metadata judge"). Soft by design: each one alone also fits honest projects,
// so they add to the triage score and are shown to the judges, but are never a hard fact for a block or the ledger.
// The cheap part reads only the registry document the scan already has; the deep part (extra requests) runs only for
// packages that are routed to a judge anyway.
import { getJson, exists } from '../registry/http.js';
import { POPULAR, popularKey } from './typosquat.js';

const DAY = 864e5;
const NPM = 'https://registry.npmjs.org';
const PYPI_INTEGRITY = 'https://pypi.org/integrity';

const sig = (id, weight, text) => ({ id, weight, text });

/** Release times of all versions, oldest first: [[version, Date]]. npm keeps unpublished versions in `time`. */
export function releaseTimes(eco, doc) {
  if (eco === 'npm') {
    return Object.entries(doc?.time || {}).filter(([k]) => k !== 'created' && k !== 'modified' && k !== 'unpublished')
      .map(([v, t]) => [v, new Date(t)]).filter(([, t]) => Number.isFinite(+t)).sort((a, b) => a[1] - b[1]);
  }
  if (eco === 'pypi') {
    return Object.entries(doc?.releases || {}).map(([v, fs]) => [v, fs.map(f => new Date(f.upload_time_iso_8601)).sort((a, b) => a - b)[0]])
      .filter(([, t]) => t && Number.isFinite(+t)).sort((a, b) => a[1] - b[1]);
  }
  return [];
}

const repoOf = v => {
  const raw = typeof v?.repository === 'string' ? v.repository : v?.repository?.url || '';
  const m = /(?:github\.com|gitlab\.com|bitbucket\.org)[/:]([\w.-]+)\/([\w.-]+?)(?:\.git)?(?:[/#?].*)?$/i.exec(raw) || /^(?:github:)?([\w.-]+)\/([\w.-]+)$/.exec(raw);
  return m ? `${m[1]}/${m[2]}`.toLowerCase() : null;
};

/** Signals from the registry document alone (no requests). */
export function cheapSignals(eco, doc, info, now = new Date()) {
  const out = [];
  const times = releaseTimes(eco, doc);
  const idx = times.findIndex(([v]) => v === info.version);
  const at = idx >= 0 ? times[idx][1] : info.publishedAt;
  const prior = idx > 0 ? times.slice(0, idx) : [];
  const prev = prior.at(-1);
  // A package that slept for a year and suddenly ships a release: how most account-takeover releases look
  // (event-stream, ua-parser-js and the 2025 phishing wave hit long-stable packages). Weight is low: maintainers return.
  if (prev && at && prior.length >= 2) {
    const gapDays = (at - prev[1]) / DAY;
    if (gapDays >= 365) out.push(sig('dormant_release', 2, `first release in ${Math.round(gapDays / 30)} months (previous ${prev[0]})`));
  }
  // Several versions within a day on a brand-new package: attackers iterate on a payload (pyhrev101 0.0.1-0.0.7).
  if (at && info.createdAt && now - info.createdAt < 7 * DAY) {
    const burst = times.filter(([, t]) => t <= at && at - t <= DAY).length;
    if (burst >= 5) out.push(sig('release_burst', 1, `${burst} versions published within 24h of this one on a package created ${Math.max(0, Math.round((now - info.createdAt) / 36e5))}h ago`));
  }
  if (eco === 'npm') {
    const versions = doc?.versions || {};
    const v = versions[info.version];
    const prevV = prev ? versions[prev[0]] : null;
    // Provenance (Sigstore attestation from CI) on the previous release but not on this one: published from a laptop
    // or a stolen token instead of the project's CI. Strongest of these signals, still not proof (CI migrations).
    if (v && prevV?.dist?.attestations && !v.dist?.attestations) out.push(sig('provenance_dropped', 4, `previous release ${prev[0]} was built with npm provenance (CI attestation), this one has none`));
    // A publisher who never published any earlier version of an established package.
    const earlier = prior.map(([x]) => versions[x]?._npmUser?.name).filter(Boolean);
    const who = v?._npmUser?.name;
    // npm trusted publishing (OIDC from the package's own CI, e.g. "GitHub Actions"): the first such release always has a
    // "new" publisher, but it is bound to the linked repository and workflow. Not a takeover shape (hot.mjs agrees).
    // 18 Dec: btrz-webhooks-emitter 2.5.2 (first OIDC release after 28 manual ones) was routed and blocked on this.
    const trusted = !!v?._npmUser?.trustedPublisher || /^npm-oidc-no-reply@github\.com$/i.test(v?._npmUser?.email || '');
    if (who && !trusted && earlier.length >= 5 && !earlier.includes(who)) out.push(sig('first_time_publisher', 2, `published by ${who}, who published none of the ${earlier.length} earlier releases`));
    if (v && prevV?.repository && !v.repository) out.push(sig('repository_removed', 1, `repository link removed since ${prev[0]}`));
    const r = repoOf(v), rp = repoOf(prevV);
    if (r && rp && r !== rp) out.push(sig('repository_changed', 1, `repository link changed from ${rp} to ${r}`));
  }
  return out;
}

const cache = new Map();
const cached = (k, f) => { if (!cache.has(k)) { cache.set(k, f().catch(() => null)); if (cache.size > 2000) cache.delete(cache.keys().next().value); } return cache.get(k); };

/** npm search: the packages a user maintains (count, newest/oldest update), and one package's weekly downloads. */
export const npmUserPackages = user => cached(`u:${user}`, async () => {
  const j = await getJson(`${NPM}/-/v1/search?text=maintainer:${encodeURIComponent(user)}&size=50`);
  if (!j) return null;
  const dates = (j.objects || []).map(o => Date.parse(o.package?.date)).filter(Number.isFinite);
  return { total: j.total ?? dates.length, oldest: dates.length ? new Date(Math.min(...dates)) : null };
});
export const npmWeeklyDownloads = name => cached(`d:${name}`, async () => {
  const j = await getJson(`${NPM}/-/v1/search?text=${encodeURIComponent(name)}&size=5`);
  const hit = (j?.objects || []).find(o => o.package?.name === name);
  return hit?.downloads?.weekly ?? null;
});
const npmRepo = name => cached(`r:${name}`, async () => {
  const p = await getJson(`${NPM}/${name.startsWith('@') ? '@' + encodeURIComponent(name.slice(1)) : encodeURIComponent(name)}`);
  const v = p?.versions?.[p?.['dist-tags']?.latest];
  return v ? { repo: repoOf(v), people: (v.maintainers || []).map(m => m.name) } : null;
});
const pypiProvenance = (name, version, file) => cached(`p:${name}@${version}`, async () => {
  if (!file) return null;
  const r = await exists(`${PYPI_INTEGRITY}/${encodeURIComponent(name)}/${encodeURIComponent(version)}/${encodeURIComponent(file)}/provenance`);
  return r === null ? null : !!r;
});

/** Signals that need extra requests; for routed packages only. Every lookup fails soft (null = unknown, no signal). */
export async function deepSignals(eco, doc, info, now = new Date()) {
  const out = [], facts = {};
  if (eco === 'npm') {
    const v = doc?.versions?.[info.version];
    const who = v?._npmUser?.name;
    if (who) {
      const u = await npmUserPackages(who);
      if (u) {
        facts.publisherPackages = u.total;
        // npm shows no account age; an account whose every package was touched in the last two weeks has no history.
        if (u.total <= 3 && u.oldest && now - u.oldest < 14 * DAY) out.push(sig('publisher_no_history', 1, `publisher ${who} maintains ${u.total} package(s), all updated in the last 14 days`));
      }
    }
    // Starjacking: the repository link of a popular package with another name, borrowing its stars and trust.
    const r = repoOf(v);
    const repoName = r?.split('/')[1];
    if (repoName && repoName !== info.name.replace(/^@[^/]+\//, '').toLowerCase() && POPULAR.npm?.has(popularKey('npm', repoName))) {
      // Monorepo siblings (@img/sharp-*, @nuxt/kit, cssnano plugins) share the repo AND the people: only a stranger counts.
      const theirs = await npmRepo(repoName);
      const mine = [who, ...(v?.maintainers || []).map(m => m.name)].filter(Boolean);
      if (theirs?.repo === r && !mine.some(m => theirs.people.includes(m))) out.push(sig('repository_borrowed', 4, `links the repository ${r} of the popular package ${repoName}`));
    }
    const dl = await npmWeeklyDownloads(info.name);
    if (dl != null) facts.weeklyDownloads = dl;
  }
  if (eco === 'pypi' && info.previousVersion) {
    const file = rel => (doc?.releases?.[rel] || []).find(f => f.packagetype === 'bdist_wheel')?.filename || (doc?.releases?.[rel] || [])[0]?.filename;
    const [before, now_] = await Promise.all([pypiProvenance(info.name, info.previousVersion, file(info.previousVersion)), pypiProvenance(info.name, info.version, file(info.version))]);
    if (before === true && now_ === false) out.push(sig('provenance_dropped', 4, `previous release ${info.previousVersion} had a PyPI attestation (trusted publishing), this one has none`));
    const owners = doc?.ownership?.roles?.length;
    if (owners != null) facts.owners = owners;
  }
  return { signals: out, facts };
}

/** Both parts together: { score, signals: [{id, weight, text}], facts }. */
export async function provenance(eco, doc, info, { now = new Date(), deep = false } = {}) {
  const signals = cheapSignals(eco, doc, info, now);
  let facts = {};
  if (deep) { const d = await deepSignals(eco, doc, info, now).catch(() => ({ signals: [], facts: {} })); signals.push(...d.signals); facts = d.facts; }
  return { score: signals.reduce((s, x) => s + x.weight, 0), signals, facts };
}
