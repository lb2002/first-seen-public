// npm's change feed (replicate.npmjs.com) announces a new revision before registry.npmjs.org's CDN serves it. Measured
// 18 Dec 08:00-08:20Z: right after a change, 14-47% of packuments were an older cached revision without the new version,
// and ~4% of brand-new packages answered 404. The monitor fetched once and moved on, so those releases were never seen.
// Fix: compare the packument's _rev with the feed's rev; on a stale or missing answer fetch again with a cache-busting
// query (fresh at once in ~80% of cases), and otherwise retry the name later.
export const revGen = rev => Number(String(rev || '').split('-')[0]) || 0;

/** true when the packument is missing or older than the revision the change feed announced. */
export function isStale(p, rev) { return !p || (!!rev && revGen(p._rev) < revGen(rev)); }

/** Highest announced revision per name in one page of _changes results. */
export function revsByName(results) {
  const out = new Map();
  for (const x of results || []) {
    const rev = x.changes?.[0]?.rev; if (!x.id || !rev) continue;
    if (revGen(rev) >= revGen(out.get(x.id))) out.set(x.id, rev);
  }
  return out;
}

/** get(name, bust?) returns a packument or null. how: 'cdn' (first answer fresh), 'bust' (fresh after cache-bust), 'stale'. */
export async function freshPackument(name, rev, get) {
  const p = await get(name);
  if (!isStale(p, rev)) return { p, how: 'cdn' };
  const q = await get(name, rev || String(Date.now()));
  if (!isStale(q, rev)) return { p: q, how: 'bust' };
  return { p: q || p, how: 'stale' };
}

/** Names whose announced revision we could not read yet, retried after growing delays; bounded so a bad hour cannot grow it. */
export class RetryQueue {
  constructor({ delays = [30e3, 120e3, 600e3], max = 5000 } = {}) { this.delays = delays; this.max = max; this.items = new Map(); }
  /** Schedule (another) retry. false = give up (tries used up).
   *  A newer announced revision is a new publish: its tries start again (19 Dec: @clanxdev2027/baileys 2.0.6, published 31 s
   *  after 2.0.5, was given up at once and both releases were never scanned). When the queue is full a new name evicts the
   *  item closest to giving up instead of being refused, so a burst of stale names cannot block new releases. */
  add(name, rev, now) {
    const it = this.items.get(name) || { name, rev, tries: 0 };
    if (this.items.has(name) && revGen(rev) > revGen(it.rev)) { it.rev = rev; it.tries = 0; }
    if (it.tries >= this.delays.length) { this.items.delete(name); return false; }
    if (!this.items.has(name) && this.items.size >= this.max) {
      let worst = null;
      for (const x of this.items.values()) if (!worst || x.tries > worst.tries || (x.tries === worst.tries && x.due < worst.due)) worst = x;
      this.items.delete(worst.name); this.evicted = (this.evicted || 0) + 1;
    }
    it.due = now + this.delays[it.tries++];
    this.items.set(name, it);
    return true;
  }
  /** Items due now; they stay queued until done() or the next add(). */
  due(now) { return [...this.items.values()].filter(it => it.due <= now); }
  rev(name) { return this.items.get(name)?.rev || null; }
  done(name) { this.items.delete(name); }
  get size() { return this.items.size; }
}
