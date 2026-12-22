// Queue priority for updates of established packages that look like a hijack, decided from registry metadata the feed
// already fetched (no download). New packages (<= 72 h) always went to the front; updates of existing packages waited
// behind them (18 Dec 16Z: up to ~15 min queue + GPU wait), and that is where account takeovers land.
// Only the order changes: every release is scanned and judged by the same rules as before.

/** npm: signals from the packument comparing this version with the one published before it. */
export function npmHijackShape(p, info) {
  if (!info?.previousVersion) return null;
  const v = p?.versions?.[info.version], prev = p?.versions?.[info.previousVersion];
  if (!v || !prev) return null;
  const out = [];
  if (info.installHookAdded) out.push('install hook added');
  // npm provenance (Sigstore attestation from CI) present before, missing now: published from somewhere else (laptop token)
  if (prev.dist?.attestations && !v.dist?.attestations) out.push('provenance dropped');
  const pub = v._npmUser?.name, prevMaint = (prev.maintainers || []).map(m => m.name);
  const trusted = v._npmUser?.trustedPublisher || /^npm-oidc-no-reply@github\.com$/i.test(v._npmUser?.email || '');
  if (pub && !trusted && pub !== prev._npmUser?.name && prevMaint.length && !prevMaint.includes(pub)) out.push(`published by ${pub}, not a maintainer of ${info.previousVersion}`);
  return out.length ? out : null;
}

/** PyPI: wheels before, source-only now (setup.py runs at install). */
export function pypiHijackShape(all, info) {
  if (!info?.previousVersion || !info.sdistOnly) return null;
  const prev = all?.releases?.[info.previousVersion] || [];
  return prev.some(f => f.packagetype === 'bdist_wheel') ? ['wheel dropped: source-only release after wheels'] : null;
}

/** Last benign verdicts per package name, so a repeat release with the same picture is not judged again (scan.js). */
export class BenignMemory {
  constructor({ max = 20000, ttlMs = 24 * 3600e3 } = {}) { Object.assign(this, { max, ttlMs }); this.m = new Map(); }
  key(eco, name) { return `${eco}:${name}`; }
  get(eco, name, now = Date.now()) {
    const e = this.m.get(this.key(eco, name));
    if (!e) return null;
    if (now - e.atMs > this.ttlMs) { this.m.delete(this.key(eco, name)); return null; }
    return { version: e.version, ts: e.ts, rules: e.rules, at: e.at };
  }
  /** Remember only a judged, passed, benign result; anything else forgets the name (next release is judged). */
  note(eco, name, version, r, now = Date.now()) {
    const k = this.key(eco, name);
    // a reused verdict or a clean unrouted pass changes nothing; a warn/block, error or hot release forgets the name
    if (r && !r.hot && r.decision === 'pass' && (r.judgeReused || !r.judged)) return;
    this.m.delete(k);
    if (!r?.judged || r.decision !== 'pass' || r.verdict?.verdict !== 'benign' || r.hot) return;
    this.m.set(k, { version: r.version || version, ts: r.triageScore ?? 0, rules: r.ruleIds || [...new Set((r.ruleHits || []).map(h => h.rule))], at: new Date(now).toISOString(), atMs: now });
    if (this.m.size > this.max) this.m.delete(this.m.keys().next().value);
  }
}
