// The First Seen network feed: what the live monitor flagged, shared with every installation without naming anyone early.
// Unconfirmed flags are published only as salted-free identifiers sha256("first-seen:v1:<eco>:<name>@<version>"):
// a site that is about to install exactly that version can match it, but the list reads as hashes, not accusations.
// Once OSV confirms a flag, the monitor reveals name, salt and Bitcoin-timestamped batch so anyone can verify the lead time.
import { createHash } from 'node:crypto';

export const FEED_URL = 'https://raw.githubusercontent.com/lb2002/first-seen-ledger/main/feed.json';
export const feedId = (eco, name, version) => createHash('sha256').update(`first-seen:v1:${eco}:${eco === 'pypi' ? name.toLowerCase().replace(/[-_.]+/g, '-') : name}@${version}`).digest('hex');

export function lookup(feed, eco, name, version) {
  if (!feed || !version) return null;
  const id = feedId(eco, name, version);
  const flag = feed.flags?.find(f => f.id === id);
  if (flag) return { kind: 'flag', ...flag };
  const rev = feed.revealed?.find(r => r.ecosystem === eco && r.name === name && r.version === version);
  return rev ? { kind: 'revealed', ...rev } : null;
}

/**
 * What a feed hit means for a release (docs/DECISIONS.md):
 * - revealed (OSV confirmed) or publicly reported after every autoreport gate: block
 * - open flag published under the publication rule (basis lists a fact and a judge): provisional block for every
 *   installation until OSV confirms it or it is retracted (a retraction removes it from the feed, which releases it)
 * - a provisional block that nobody confirms (OSV entry or public report) within PROVISIONAL_DAYS drops to warn by itself
 * - older open flags without a basis (before the rule, 18 Dec): warn
 */
export const PROVISIONAL_DAYS = 7;
export function networkDecision(hit, now = Date.now()) {
  if (!hit) return null;
  if (hit.kind === 'revealed' || hit.reported) return 'block';
  const b = Array.isArray(hit.basis) ? hit.basis : [];
  if (!b.some(x => x === 'theft' || x === 'freshDep') || !b.some(x => x === 'judge' || x === 'claude')) return 'warn';
  const age = hit.at ? (now - Date.parse(hit.at)) / 864e5 : 0;
  return age > PROVISIONAL_DAYS ? 'warn' : 'block';
}
export const isProvisional = hit => !!hit && hit.kind === 'flag' && !hit.reported && networkDecision(hit) === 'block';
export const OPEN_FLAG_NOTE = 'flagged by the First Seen live monitor, not confirmed yet';
/** One wording for every surface (CLI, agent hook, public check, Forge): why the network decided what it did. */
export function netHeadline(hit) {
  const net = networkDecision(hit);
  if (!net) return null;
  if (hit.kind === 'revealed') { const ids = hit.osv_ids || (hit.osv ? [hit.osv] : []); return `Flagged by the First Seen live monitor, confirmed${ids.length ? ' ' + ids.join(', ') : hit.confirmed_by ? ` by ${hit.confirmed_by}` : ''}`; }
  if (hit.reported) return 'Flagged by the First Seen live monitor, reported to OpenSSF';
  if (net === 'block') return `Provisionally blocked by the First Seen network (fact and judge: ${hit.basis.join(' + ')}); released when retracted; a warning after ${PROVISIONAL_DAYS} days without confirmation`;
  return 'Flagged by the First Seen live monitor, not confirmed yet: check before installing';
}
const RANK = { pass: 0, warn: 1, block: 2 };
/** The stricter of a local decision and the network's ('error' stays unless the network blocks). */
export const stricter = (local, net) => !net ? local : (RANK[net] ?? 0) > (RANK[local] ?? -1) ? net : local;

// True median (mean of the two middle values for an even count): the upper middle value overstated the lead (1.4 h vs 1.27 h, impact review 19 Dec).
export function median(xs) { const s = xs.filter(x => x != null).sort((a, b) => a - b), n = s.length; return !n ? null : n % 2 ? s[(n - 1) / 2] : Math.round(((s[n / 2 - 1] + s[n / 2]) / 2) * 100) / 100; }
