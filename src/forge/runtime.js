// Wiring the engine to Forge: egress through @forge/api fetch, judge through Forge LLM, cache in Forge storage.
import { fetch as forgeFetch } from '@forge/api';
import { redact, redactText } from './redact.js';
import { chat as forgeChat } from '@forge/llm';
import { kvs, WhereConditions } from '@forge/kvs';
import { createHash } from 'node:crypto';
import { scanPackage, setFetch, setOsvFetch, ENGINE_VERSION, feedLookup, FEED_URL, networkDecision, isProvisional, stricter } from '../engine/index.js';

// Forge allows about 100 outbound requests per invocation (more only with a longer timeoutSeconds). Counting them lets a
// merge check on a big lockfile stop starting new deep scans before the limit and hand the rest to the background queue,
// instead of every later fetch failing ("Check failed" on 60 of 85 packages, live 17 Dec 20:42Z).
let egress = 0;
export const egressCount = () => egress;
const countedFetch = (...args) => { egress++; return forgeFetch(...args); };
export const egressFetch = countedFetch;
// The engine now aborts timed-out requests with an AbortSignal (monitor fix, 19 Dec). Forge egress keeps its old
// behaviour (no signal passed) until that is tested on Forge.
setFetch((url, init) => { if (init?.signal) { const { signal: _s, ...rest } = init; init = rest; } return countedFetch(url, init); });
setOsvFetch(countedFetch);

// Hard daily cap on model calls for the whole site (merge check, Jira panel, Rovo/MCP, public check together).
// Past it the engine falls back to the static tiers, so cost can never run away. ~4k tokens per call:
// 400 calls = at most ~1.6M tokens/day, about $1 with Haiku 5.5 and about $6 if every call went to Sonnet 5.5.
export const AI_CALLS_PER_DAY = Number(process.env.FIRST_SEEN_AI_CALLS_PER_DAY) || 400;
export async function aiBudgetLeft() { return AI_CALLS_PER_DAY - ((await kvs.get(`ai-calls:${new Date().toISOString().slice(0, 10)}`)) || 0); }
// Atlassian's own limit: apps that are not paid Marketplace apps may use $1.00 of Forge LLM per hour. Past it every model
// call fails for the rest of the hour (held-out run 17 Dec: hit after ~40 calls with Sonnet escalations). We stop at
// $0.80/hour by our own estimate (list prices per 1M tokens), so the merge check keeps some headroom, and when Forge
// reports the limit anyway we stop calling until the hour turns.
const PRICE = { 'claude-haiku-5-5': [0.5, 2.5], 'claude-sonnet-5-5': [2, 10] };
export const AI_USD_PER_HOUR = Number(process.env.FIRST_SEEN_AI_USD_PER_HOUR) || 0.8;
const hourKey = () => `ai-usd:${new Date().toISOString().slice(0, 13)}`;
export const usd = (model, inTok, outTok) => { const [i, o] = PRICE[model] || PRICE['claude-sonnet-5-5']; return (inTok * i + outTok * o) / 1e6; };
export async function aiHourSpent() { return (await kvs.get(hourKey())) || 0; }
// Background callers (the live monitor's cloud overflow, held-out evals) may only use the budget above this reserve, so a
// busy monitor can never leave the people using the site (merge check, Jira panel, Rovo/MCP, public check) without AI review.
export const AI_INTERACTIVE_RESERVE = Number(process.env.FIRST_SEEN_AI_RESERVE) || 120;
// Side callers anyone can trigger (the anonymous public check, blind checks from the Jira panel) stop this many calls
// earlier, so the last share of the day is left for merge checks and issue-linked scans (security review 19 Dec: a
// Jira user looping blind checks could otherwise turn every merge check into static rules only).
export const AI_MERGE_RESERVE = Number(process.env.FIRST_SEEN_AI_MERGE_RESERVE) || 60;
export const sideChat = req => chat(req, { side: true });
export const chat = async (req, { background = false, side = false } = {}) => {
  const k = `ai-calls:${new Date().toISOString().slice(0, 10)}`;
  const n = (await kvs.get(k)) || 0;
  if (n >= AI_CALLS_PER_DAY) throw new Error(`daily AI limit of ${AI_CALLS_PER_DAY} model calls reached`);
  if (side && n >= AI_CALLS_PER_DAY - AI_MERGE_RESERVE) throw new Error(`daily AI share for side checks used up (${AI_CALLS_PER_DAY - AI_MERGE_RESERVE} of ${AI_CALLS_PER_DAY} calls today; the rest is kept for merge checks)`);
  if (background && n >= AI_CALLS_PER_DAY - AI_INTERACTIVE_RESERVE) throw new Error(`background AI share used up (${AI_CALLS_PER_DAY - AI_INTERACTIVE_RESERVE} of ${AI_CALLS_PER_DAY} calls today; the rest is kept for interactive checks)`);
  const hk = hourKey(), spent = (await kvs.get(hk)) || 0;
  const est = usd(req.model, JSON.stringify(req.messages || []).length / 3.5, 600);
  if (spent + est > AI_USD_PER_HOUR) throw new Error(`hourly AI limit reached (about $${spent.toFixed(2)} of $${AI_USD_PER_HOUR} this hour)`);
  if (side && spent + est > AI_USD_PER_HOUR * 0.8) throw new Error(`hourly AI share for side checks used up (about $${spent.toFixed(2)} of $${(AI_USD_PER_HOUR * 0.8).toFixed(2)})`);
  if (background && spent + est > AI_USD_PER_HOUR * 0.6) throw new Error(`background AI share of this hour used up (about $${spent.toFixed(2)} of $${(AI_USD_PER_HOUR * 0.6).toFixed(2)})`);
  await kvs.set(k, n + 1);
  let resp;
  try { resp = await forgeChat(req); }
  catch (e) {
    if (/per hour|\$1\.00|usage limit/i.test(String(e?.message || e))) { await kvs.set(hk, AI_USD_PER_HOUR); throw new Error(`hourly AI limit reached (Forge LLM: ${String(e?.message || e).slice(0, 120)})`); }
    throw e;
  }
  const u = resp?.usage || {};
  const inTok = u.prompt_tokens ?? u.input_tokens, outTok = u.completion_tokens ?? u.output_tokens;
  await kvs.set(hk, ((await kvs.get(hk)) || 0) + (inTok != null ? usd(req.model, inTok, outTok || 0) : est));
  return resp;
};
// Forge KVS keys allow only [a-zA-Z0-9:._ -#]: '@', '/' and friends (scoped npm, Hugging Face repos) are hex-escaped.
export const safeKey = s => String(s).replace(/[^a-zA-Z0-9:._-]/g, c => '#' + c.codePointAt(0).toString(16)).slice(0, 480);
export const findingKey = (eco, name, version) => safeKey(`finding:${eco}:${name}@${version}`);
const key = (eco, name, version) => safeKey(`scan:${ENGINE_VERSION}:${eco}:${name}@${version}`);
export const cacheKey = key;

/** Slim result for storage and UI (Forge KVS values are size-limited). */
export function slim(r) {
  const { bundle, ...rest } = redact(r);
  if (rest.verdict) rest.verdict = { verdict: rest.verdict.verdict, confidence: rest.verdict.confidence, category: rest.verdict.category, trigger: rest.verdict.trigger, summary: rest.verdict.summary, injection: rest.verdict.injection, iocs: rest.verdict.iocs?.slice(0, 6), evidence: rest.verdict.evidence?.slice(0, 4).map(e => ({ path: e.path, from: e.line_start, to: e.line_end, why: e.why, lines: e.lines.slice(0, 12) })), model: rest.verdict.model, problems: rest.verdict.problems };
  return rest;
}

/** Allow list entries: "npm:name" (every version), "npm:name@1.2.3" or "pypi:name==1.2.3" (one version; what the
 *  one-click Allow button writes, so a later hijacked release is still checked). A bare "name" means npm. */
export function parseAllow(entry) {
  let s = String(entry || '').trim();
  if (!s) return null;
  let eco = 'npm';
  const m = /^([a-z]+):(.+)$/i.exec(s);
  if (m) { eco = m[1].toLowerCase(); s = m[2]; }
  let name = s, version = null;
  const eq = s.indexOf('==');
  if (eq > 0) { name = s.slice(0, eq); version = s.slice(eq + 2); }
  else { const at = s.lastIndexOf('@'); if (at > 0) { name = s.slice(0, at); version = s.slice(at + 1); } }
  return { ecosystem: eco, name: name.trim(), version: version?.trim() || null };
}
/** An allow-list line that names a real package: known ecosystem, a name without spaces. Typos are reported, not stored. */
const ALLOW_ECOS = new Set(['npm', 'pypi', 'crates', 'rubygems', 'openvsx', 'huggingface']);
export function validAllow(entry) {
  const a = parseAllow(entry);
  return !!a && ALLOW_ECOS.has(a.ecosystem) && /^[@A-Za-z0-9._\-\/]+$/.test(a.name) && (!a.version || /^[^\s]+$/.test(a.version));
}
export function isAllowed(allow, ecosystem, name, version) {
  return (allow || []).some(e => { const a = parseAllow(e); return a && a.ecosystem === ecosystem && a.name === name && (!a.version || a.version === version); });
}
export const allowEntry = (ecosystem, name, version) => `${ecosystem}:${name}${version ? (ecosystem === 'pypi' ? '==' : '@') + version : ''}`;

// A merge check scans many packages in one invocation: read settings and the network feed once, not once per package.
// Short memo only, so an admin's change (allow list, mode) applies on the next run.
let settingsMemo = null;
export async function getSettings() {
  if (settingsMemo && Date.now() - settingsMemo.at < 3000) return settingsMemo.value;
  const value = (await kvs.get('settings')) || { mode: 'block', allow: [] };
  settingsMemo = { at: Date.now(), value };
  return value;
}
export function forgetSettings() { settingsMemo = null; }
export async function setSettings(s) { await kvs.set('settings', s); settingsMemo = { at: Date.now(), value: s }; return s; }

/** The First Seen network feed (live monitor flags), cached for 10 minutes. Never fails a scan. */
let feedMemo = null;
export async function networkFeed() {
  if (feedMemo && Date.now() - feedMemo.at < 60e3) return feedMemo.feed;
  const feed = await loadNetworkFeed();
  if (feed) feedMemo = { at: Date.now(), feed };
  return feed;
}

async function loadNetworkFeed() {
  const cached = await kvs.get('network-feed');
  if (cached && Date.now() - cached.fetchedAt < 600e3) return cached.feed;
  try {
    const r = await countedFetch(process.env.FIRST_SEEN_FEED_URL || FEED_URL);
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    const feed = await r.json();
    // keep it small enough for one storage value
    const slimFeed = { updated: feed.updated, stats: feed.stats, flags: (feed.flags || []).slice(-1500), revealed: (feed.revealed || []).slice(-200).map(({ salt, line, ...x }) => x) };
    await kvs.set('network-feed', { fetchedAt: Date.now(), feed: slimFeed });
    return slimFeed;
  } catch { return cached?.feed || null; }
}

function applyNetwork(r, hit) {
  if (!hit) return r;
  const when = hit.at || hit.flagged_at;
  const net = networkDecision(hit);
  const note = hit.kind === 'flag' ? `First Seen network ${hit.reported ? `flagged and publicly reported (${hit.reported})` : isProvisional(hit) ? `blocked provisionally (${hit.basis.join(' + ')}; released when retracted, a warning after 7 days without confirmation)` : 'flagged (not confirmed yet)'} this version at ${when}, timestamped commitment ${String(hit.commitment || '').slice(0, 12)}…` : `First Seen network flagged this at ${when}, ${hit.lead_hours} h before ${hit.osv_ids?.join(', ')}`;
  const decision = stricter(r.decision, net);
  const headline = decision === r.decision && r.headline ? r.headline : net === 'block' ? (isProvisional(hit) ? `Provisionally blocked by the First Seen network (fact and judge): ${hit.category || 'malware'}` : `Flagged by the First Seen network: ${hit.category || 'malware'}`) : `First Seen live monitor flagged this version (not confirmed yet): check before merging`;
  return { ...r, decision, network: hit, headline, signals: [note, ...(r.signals || [])] };
}

// A result made while OSV, the archive or the AI model was unavailable is only kept for a while, then checked again:
// otherwise a package first seen during a model-quota hour would keep its static-only verdict forever.
const INCOMPLETE_TTL_MS = 15 * 60e3;
export const stale = hit => hit.incomplete && !(Date.now() - Date.parse(hit.scannedAt || 0) < INCOMPLETE_TTL_MS);

/** Cached scan: one package version is judged once per site. "Removed by npm" results are re-checked (cheap, no AI):
 *  before #54 that fact was wrong for tslib@2.9.1 and staged-publishing packages, and a takedown can also be undone. */
// A package the rules sent to the AI review (triage score 4+) that could not be reviewed (quota, model error) must not
// read as a clean Pass: it is a visible Warn until the re-check 15 minutes later (security review 19 Dec).
export function notJudged(r) {
  if (r && r.incomplete === 'ai' && r.decision === 'pass' && (r.triageScore ?? 0) >= 4) {
    r.decision = 'warn';
    r.headline = `Not AI-reviewed yet: the code rules found signals that need the AI review, which is unavailable right now (${/limit|quota|share/i.test(r.judgeError || '') ? 'AI quota' : 'model error'}). Checked again after 15 minutes.`;
  }
  return r;
}
export async function scan(item, { force = false, mayFetch = null } = {}) {
  const settings = await getSettings();
  if (isAllowed(settings.allow, item.ecosystem, item.name, item.version)) return { ...item, decision: 'pass', allowListed: true, headline: 'on the allow list', signals: ['on the allow list'] };
  const feed = await networkFeed();
  if (item.version && !force) { const hit = await kvs.get(key(item.ecosystem, item.name, item.version)); if (hit && !hit.removedByRegistry && !stale(hit)) return applyNetwork({ ...hit, cached: true }, feedLookup(feed, item.ecosystem, hit.name || item.name, hit.version)); }
  // Not cached: a deep scan needs registry requests. The caller may say no (out of egress budget) -> null = check later.
  if (mayFetch && !mayFetch()) return null;
  const r = applyNetwork(notJudged(slim(await scanPackage(item, { chat }))), feedLookup(feed, item.ecosystem, item.name, item.version));
  if (!r.network && r.version) Object.assign(r, applyNetwork(r, feedLookup(feed, item.ecosystem, r.name, r.version)));
  // A range in package.json resolves to a version only now: a one-version allow entry applies to it as well.
  if (!item.version && r.version && isAllowed(settings.allow, item.ecosystem, item.name, r.version)) return { ...item, version: r.version, decision: 'pass', allowListed: true, headline: 'on the allow list', signals: ['on the allow list'] };
  if (r.version && r.decision !== 'error') {
    await kvs.set(key(item.ecosystem, item.name, r.version), r);
    if (r.decision !== 'pass') await recordFinding(r, item.context);
  }
  return r;
}

export async function recordFinding(r, context = {}) {
  const k = findingKey(r.ecosystem, r.name, r.version);
  const prev = await kvs.get(k);
  const f = prev || { ecosystem: r.ecosystem, name: r.name, version: r.version, firstSeenAt: r.scannedAt, decision: r.decision, headline: r.headline, category: r.verdict?.category, contexts: [], known: r.known || null, removedByRegistry: !!r.removedByRegistry };
  if (context && Object.keys(context).length) f.contexts = [...(f.contexts || []), { ...context, at: new Date().toISOString() }].slice(-10);
  f.decision = r.decision; f.headline = redactText(r.headline || f.headline);
  // A newer scan replaces the facts of an older one (an earlier 'Removed by npm security team' that is now 'Known malware').
  if (r.verdict?.category) f.category = r.verdict.category;
  if (r.known !== undefined) f.known = r.known || null;
  f.removedByRegistry = !!r.removedByRegistry;
  await kvs.set(k, f);
  return f;
}

export async function findings(limit = 50, { includeRetracted = false } = {}) {
  const out = [];
  let cursor;
  do {
    const page = await kvs.query().where('key', WhereConditions.beginsWith('finding:')).limit(100).cursor(cursor).getMany();
    out.push(...page.results.map(x => x.value)); cursor = page.nextCursor;
  } while (cursor && out.length < 500);
  return out.map(redact).filter(f => includeRetracted || !f.retracted).sort((a, b) => (b.firstSeenAt || '').localeCompare(a.firstSeenAt || '')).slice(0, limit);
}

/** Retract findings judged false positives: kept for audit (retracted.at/why) but hidden from every list, Rovo action and confirm job. */
export async function retractFindings(match, why = 'false positive', { version = null, undo = false } = {}) {
  const re = new RegExp(match);
  const all = await findings(500, { includeRetracted: true });
  const hit = [];
  for (const f of all) {
    if (!re.test(`${f.ecosystem}:${f.name}`) || (version && f.version !== version)) continue;
    if (undo ? !f.retracted : f.retracted) continue;
    if (undo) delete f.retracted; else f.retracted = { at: new Date().toISOString(), why: String(why).slice(0, 200) };
    await saveFinding(f); hit.push(`${f.ecosystem}:${f.name}@${f.version}`);
  }
  return hit;
}

export async function saveFinding(f) { await kvs.set(findingKey(f.ecosystem, f.name, f.version), f); }

// Background results for packages a merge check left as "Checking": one key per package (many workers finish at
// once; separate keys avoid lost updates), merged into the pull request rows when the panel reads them.
const urlId = url => createHash('sha256').update(String(url)).digest('hex').slice(0, 16);
export const prItemKey = (issueKey, url, eco, name) => safeKey(`pritem:${issueKey}:${urlId(url)}:${eco}:${name}`);
export async function savePrItem(issueKey, url, item) { await kvs.set(prItemKey(issueKey, url, item.ecosystem, item.name), { ...item, at: new Date().toISOString() }); }
const RANK = { block: 4, warn: 3, pending: 2, error: 1, pass: 0 };
export async function issueResults(issueKey, { raw = false } = {}) {
  const cur = (await kvs.get(safeKey(`issue:${issueKey}`))) || { prs: [] };
  if (raw || !cur.prs.some(p => p.items?.some(i => i.decision === 'pending'))) return cur;
  const done = new Map();
  let cursor;
  do {
    const page = await kvs.query().where('key', WhereConditions.beginsWith(safeKey(`pritem:${issueKey}:`))).limit(100).cursor(cursor).getMany();
    for (const x of page.results) done.set(x.key, x.value); cursor = page.nextCursor;
  } while (cursor && done.size < 1000);
  for (const pr of cur.prs) {
    let changed = false;
    for (const i of pr.items || []) {
      if (i.decision !== 'pending') continue;
      const d = done.get(prItemKey(issueKey, pr.url, i.ecosystem, i.name));
      if (d && d.at >= pr.at && (!i.version || !d.version || d.version === i.version)) { Object.assign(i, { decision: d.decision, version: i.version || d.version, headline: d.headline, advisory: d.advisory, evidence: d.evidence }); changed = true; }
    }
    if (changed) pr.decision = pr.items.reduce((m, i) => RANK[i.decision] > RANK[m] ? i.decision : m, 'pass');
  }
  return cur;
}
export async function linkIssue(issueKey, pr) {
  const cur = await issueResults(issueKey, { raw: true });
  cur.prs = [pr, ...cur.prs.filter(p => p.url !== pr.url)].slice(0, 10);
  await kvs.set(safeKey(`issue:${issueKey}`), cur);
}

export const ISSUE_KEY = /\b([A-Z][A-Z0-9]{1,9}-\d+)\b/;
export function withTimeout(promise, ms, fallback) { return Promise.race([promise, new Promise(res => setTimeout(() => res(fallback), ms))]); }
