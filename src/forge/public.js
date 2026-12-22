// Public package check (home users, the finds page, scripts): no key, GET only, off unless the admin turns it on.
// Daily caps keep the site owner's cost bounded: every check runs the free tiers (registry facts, static rules,
// network feed, OSV); only the first AI_PER_DAY uncached checks of a UTC day also get the Claude judge.
import { kvs } from '@forge/kvs';
import { scanPackage, normalizeEcosystem, feedLookup, networkDecision, netHeadline, stricter } from '../engine/index.js';
import { chat, slim, networkFeed, getSettings, cacheKey, stale } from './runtime.js';

export const CHECKS_PER_DAY = 2000, AI_PER_DAY = 25;
const NAME = /^(@[a-z0-9._~-]+\/)?[A-Za-z0-9._~-]{1,214}$/;
const VERSION = /^[A-Za-z0-9.+_~-]{1,64}$/;
const headers = { 'Content-Type': ['application/json'], 'Access-Control-Allow-Origin': ['*'], 'Cache-Control': ['public, max-age=300'] };
const out = (statusCode, body) => ({ statusCode, headers, body: JSON.stringify(body) });

async function bump(counter, limit) {
  const k = `public:${counter}:${new Date().toISOString().slice(0, 10)}`;
  const n = (await kvs.get(k)) || 0;
  if (n >= limit) return false;
  await kvs.set(k, n + 1);
  return true;
}

/** query: eco, name, version (optional: latest). Answer: decision, headline, reasons, cited evidence, network status. */
export async function publicCheck(q, { settings = null } = {}) {
  const s = settings || await getSettings();
  if (!s.publicCheck) return out(403, { error: 'the public check is turned off on this site' });
  const ecosystem = normalizeEcosystem(String(q.eco || 'npm'));
  const name = String(q.name || ''), version = q.version ? String(q.version) : undefined;
  if (!ecosystem || !NAME.test(name) || (version && !VERSION.test(version))) return out(400, { error: 'use ?op=check&eco=npm&name=<package>&version=<version>' });
  const feed = await networkFeed();
  let r = version ? await kvs.get(cacheKey(ecosystem, name, version)) : null;
  // A cached result made while the AI model was unavailable (quota) is re-checked after 15 min, as in the merge check.
  if (r && stale(r)) r = null;
  let ai = !!r?.judged, budgetOut = false;
  // Only new scans count toward the daily cap: answers from the cache cost two KVS reads, so a script that loops over
  // known packages cannot shut the service off for every CLI user (security review 19 Dec).
  if (!r && !(await bump('checks', CHECKS_PER_DAY))) return out(429, { error: 'daily limit of new public checks reached; already checked versions still answer. Try again tomorrow or use npx first-seen' });
  if (!r) {
    // The AI budget is spent only when the scan actually asks the judge: before, every uncached clean lookup (left-pad,
    // the finds page) used one of the 25 daily slots and switched off the AI review for every CLI user (tech review 19 Dec).
    let asked = false, allowed = true;
    const budgetChat = async (...a) => {
      if (!asked) { asked = true; allowed = await bump('ai', AI_PER_DAY); }
      if (!allowed) { budgetOut = true; throw new Error('daily AI limit of the public check reached'); }
      return chat(a[0], { side: true });
    };
    r = slim(await scanPackage({ ecosystem, name, version }, { chat: budgetChat }));
    if (r.judgeError) budgetOut = true;
    ai = !budgetOut && !!r.judged;
    // Only cache when the AI judge was available: a free-tier-only result in the shared cache would let the
    // merge check and the issue panel reuse it and skip the AI review (cache poisoning via the public endpoint).
    if (!budgetOut && r.version && r.decision !== 'error') await kvs.set(cacheKey(ecosystem, r.name, r.version), r);
  }
  const hit = feedLookup(feed, ecosystem, r.name || name, r.version || version);
  const net = networkDecision(hit), decision = stricter(r.decision, net);
  return out(200, {
    package: `${ecosystem}:${r.name || name}@${r.version || version || '?'}`, decision,
    headline: net === 'block' || (net === 'warn' && decision === 'warn' && r.decision !== 'warn') ? netHeadline(hit) : r.headline || (decision === 'pass' ? 'no red flags' : ''),
    reasons: (r.signals || []).slice(0, 6), evidence: (r.verdict?.evidence || []).slice(0, 3).map(e => ({ file: e.path, line: e.from, why: e.why })),
    ai_reviewed: ai, known_advisories: r.known || null, checked_at: r.scannedAt || new Date().toISOString(),
    note: ai ? undefined : budgetOut ? 'Checked with the free tiers only: today\'s AI budget of this public service is used up. Run npx first-seen --ollama <model> for a local AI review.' : 'Checked with the free tiers (registry facts, static code rules, public feed, OSV); nothing in them called for an AI review.',
  });
}
