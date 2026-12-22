// Automatic reporting to ossf/malicious-packages (Linus, 16 Dec: automatic when we are sure; same idea as Gatekeeper).
// A report goes out on its own only if ALL gates pass. Everything else stays a draft for a human (report.mjs).
//   1. new package: created < 7 days ago, <= 10 versions, not a top-8000 name
//   2. local model: malicious, confidence >= 0.85, with citations that code validated
//   3. second, independent model (Claude via the First Seen Forge app) also says malicious >= 0.85
//   4. static gate, no model: a file that runs at install time (or a file the models cited) both collects
//      secrets/host data and sends them out, or runs a strong rule (pipe-to-shell, decoded eval, exfil service),
//      or a registry fact: code loads a package nobody can read, or an update adds a dependency that is not public
//   5. not already in OSV, no open PR for the package, at most DAILY_LIMIT reports a day
//   6. circuit breaker: if OpenSSF closes one of our PRs without merging (and not as a duplicate), stop for good
// The detection is committed to the Bitcoin-timestamped ledger BEFORE the report is sent.
import { POPULAR } from '../src/engine/triage/typosquat.js';
import { knownMalicious } from '../src/engine/registry/osv.js';
import { osvDraft, OSV_DIR } from './report.mjs';
import { STRONG } from '../src/engine/triage/content.js';

export const MAX_OPEN_PRS = Number(process.env.AUTOREPORT_MAX_OPEN_PRS) || 4;
export const DAILY_LIMIT = 5, MAX_AGE_DAYS = 7, MAX_VERSIONS = 10, MIN_CONF = 0.85;
const UPSTREAM = 'ossf/malicious-packages', FORK_OWNER = process.env.REPORT_FORK_OWNER || 'lb2002';
const COLLECT = new Set(['env_dump', 'py_env_dump', 'secret_paths', 'host_fingerprint']);
const SEND = new Set(['network_call', 'py_network', 'exfil_service', 'raw_ip_url', 'hex_dns_label', 'hardcoded_channel', 'encoded_url']);
// STRONG comes from the engine so the autoreport gate and the ledger gate (src/engine/verdict/gate.js) never drift apart.

export function staticGate(r) {
  const files = new Set([...(r.installFiles || []), ...(r.verdict?.evidence || []).map(e => e.path)]);
  const by = new Map();
  for (const h of r.ruleHits || []) if (files.has(h.path)) { if (!by.has(h.path)) by.set(h.path, new Set()); by.get(h.path).add(h.rule); }
  for (const [path, rules] of by) {
    const collect = [...rules].some(x => COLLECT.has(x)), send = [...rules].some(x => SEND.has(x));
    if (collect && send) { const c = [...rules].filter(x => COLLECT.has(x)), s = [...rules].filter(x => SEND.has(x)); return { ok: true, why: `${path}: collects (${c}) and sends (${s})`, path, collect: c, send: s, install: (r.installFiles || []).includes(path) }; }
    const strong = [...rules].filter(x => STRONG.has(x));
    if (strong.length && (r.installFiles || []).includes(path)) return { ok: true, why: `${path} runs at install time: ${strong}`, path, strong, install: true };
  }
  // A registry fact, not an opinion: the update adds a dependency someone else created hours ago (hijack shape).
  // A dependency nobody can read (private, internal, JSR, unpublished) is NOT enough for a public report
  // (docs/DECISIONS.md: soft facts never count); such releases stay drafts for a human.
  const fact = [...(r.registryFacts || []), ...(r.signals || [])].find(x => /update adds .*created \d+h ago$/.test(x) && !/by a maintainer of this package/.test(x));
  if (fact) return { ok: true, why: `registry fact: ${fact}`, fact };
  return { ok: false, why: 'static check did not confirm collection plus exfiltration, or a dependency created hours ago by someone else' };
}

export function newPackage(info, now = new Date()) {
  const popular = POPULAR[info.ecosystem]?.has(info.ecosystem === 'pypi' ? info.name.toLowerCase() : info.name);
  if (popular) return { ok: false, why: 'popular package' };
  if (!info.createdAt || now - info.createdAt > MAX_AGE_DAYS * 86400e3) return { ok: false, why: 'package older than 7 days' };
  if ((info.versionCount ?? 99) > MAX_VERSIONS) return { ok: false, why: 'too many versions' };
  return { ok: true };
}

export async function secondOpinion(f, minConf = MIN_CONF) {
  const url = process.env.FORGE_INGEST_URL, key = process.env.FORGE_INGEST_KEY;
  if (!url || !key) return { ok: false, why: 'no second model configured (FORGE_INGEST_URL)' };
  const r = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json', 'x-first-seen-key': key }, body: JSON.stringify({ op: 'scan', item: { ecosystem: f.eco, name: f.name, version: f.version }, nocache: true, forceJudge: true, skipOsv: true }), signal: AbortSignal.timeout(90000) });
  if (!r.ok) return { ok: false, why: `second model HTTP ${r.status}` };
  const j = await r.json();
  const v = j.verdict;
  const ok = v?.verdict === 'malicious' && (v.confidence ?? 0) >= minConf && (v.evidence || []).length > 0;
  return { ok, why: ok ? `Claude (${v.model}) agrees: ${v.summary}` : `Claude says ${v?.verdict || 'nothing'} (${v?.confidence ?? '?'})`, verdict: v };
}

const gh = (path, init = {}) => fetch(`https://api.github.com${path}`, { ...init, headers: { Authorization: `Bearer ${process.env.GITHUB_REPORT_TOKEN}`, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'first-seen-monitor', ...(init.headers || {}) } });
const ghJson = async (path, init) => { const r = await gh(path, init); if (!r.ok) throw new Error(`GitHub ${init?.method || 'GET'} ${path}: ${r.status} ${(await r.text()).slice(0, 160)}`); return r.json(); };
const slug = n => n.replace(/^@/, '').replace(/[^a-zA-Z0-9.-]+/g, '-');
const branch = f => `first-seen-${f.eco}-${slug(f.name)}`.toLowerCase().slice(0, 100);
const pathFor = f => `osv/malicious/${OSV_DIR[f.eco]}/${f.name}/MAL-0000-first-seen-${slug(f.name)}.json`;

async function existingPr(f) {
  const a = await ghJson(`/repos/${UPSTREAM}/pulls?head=${FORK_OWNER}:${branch(f)}&state=all`);
  if (a.length) return a[0].html_url;
  const s = await ghJson(`/search/issues?q=${encodeURIComponent(`repo:${UPSTREAM} is:pr in:title "${f.name}"`)}`);
  return s.items?.[0]?.html_url || null;
}

// ossf/malicious-packages requires DCO: the commit carries the maintainer's sign-off, read from env, never hardcoded.
const signoff = () => process.env.REPORT_SIGNOFF ? `\n\nSigned-off-by: ${process.env.REPORT_SIGNOFF}` : '';
// Campaign context for reviewers: a near-identical name of known malware (ossf list or an earlier First Seen flag).
export const campaignNote = f => f.sibling ? `\n\nCampaign: the name is one or two edits from \`${f.sibling}\`, already known as malicious.` : '';
async function submit(f, osv, digest) {
  const base = await ghJson(`/repos/${UPSTREAM}/git/ref/heads/main`);
  await ghJson(`/repos/${FORK_OWNER}/malicious-packages/git/refs`, { method: 'POST', body: JSON.stringify({ ref: `refs/heads/${branch(f)}`, sha: base.object.sha }) });
  await ghJson(`/repos/${FORK_OWNER}/malicious-packages/contents/${pathFor(f)}`, { method: 'PUT', body: JSON.stringify({ message: `Add malicious ${f.eco} package ${f.name}${signoff()}`, branch: branch(f), content: Buffer.from(JSON.stringify(osv, null, 2) + '\n').toString('base64') }) });
  const open = await ghJson(`/search/issues?q=${encodeURIComponent(`repo:${UPSTREAM} is:pr is:open author:${FORK_OWNER}`)}`);
  const pr = await ghJson(`/repos/${UPSTREAM}/pulls`, { method: 'POST', body: JSON.stringify({
    title: `Add malicious ${f.eco} package ${f.name}`, head: `${FORK_OWNER}:${branch(f)}`, base: 'main', draft: (open.total_count || 0) >= 3,
    body: `Submitted automatically by First Seen (https://github.com/lb2002/first-seen-ledger) on behalf of Linus Baumberger, who maintains it.\n\nFirst Seen only submits on its own when two independent models (a local model and Claude) both classify the version as malicious with cited code, and a static check without any model confirms that code which runs at install time collects secrets or host data and sends them out. The detection was committed to the public First Seen ledger (OpenTimestamps and RFC 3161 timestamps) before this report (sha256 ${digest}).${campaignNote(f)}`,
  }) });
  return pr.html_url;
}

/** Breaker: any of our PRs closed without merge, and the package is not in OSV (so not a duplicate) -> stop. */
export async function breakerTripped(state) {
  for (const f of Object.values(state.flags)) {
    if (!f.reportPr || f.reportChecked === 'merged') continue;
    const pr = await ghJson(`/repos/${UPSTREAM}/pulls/${f.reportPr.split('/').pop()}`);
    if (pr.merged_at) { f.reportChecked = 'merged'; continue; }
    if (pr.state === 'closed') {
      const listed = (await knownMalicious(f.eco, f.name, f.version))?.length;
      if (listed) { f.reportChecked = 'merged'; continue; }
      state.autoreportStopped = `${f.reportPr} closed without merge at ${new Date().toISOString()}`;
      return true;
    }
  }
  return false;
}

/** Try one flag. Returns {result, why}. Never throws past a submission (no double reports). */
export async function maybeReport(state, digest, r, info, { dataDir, log = console.log } = {}) {
  const f = state.flags[digest];
  const mode = process.env.GITHUB_REPORT_TOKEN ? (process.env.AUTOREPORT || 'live') : 'off';
  if (mode === 'off' || state.autoreportStopped) return { result: 'draft', why: state.autoreportStopped || 'no GITHUB_REPORT_TOKEN' };
  if (!OSV_DIR[f.eco]) return { result: 'draft', why: `no OSV ecosystem for ${f.eco}` };
  const gates = [];
  const pk = newPackage(info); gates.push(pk);
  const v = r.verdict; gates.push({ ok: v?.verdict === 'malicious' && (v.confidence ?? 0) >= MIN_CONF && (v.evidence || []).length > 0, why: 'local model' });
  const st = staticGate(r); gates.push(st);
  const failed = gates.find(g => !g.ok);
  if (failed) return { result: 'draft', why: failed.why };
  if (mode === 'live' && !process.env.REPORT_SIGNOFF) return { result: 'draft', why: 'no REPORT_SIGNOFF (DCO sign-off required by ossf)' };
  const so = await secondOpinion(f); if (!so.ok) return { result: 'draft', why: so.why };
  if ((await knownMalicious(f.eco, f.name, f.version))?.length) return { result: 'skipped', why: 'already in OSV' };
  const day = new Date().toISOString().slice(0, 10);
  state.reportDays = state.reportDays || {};
  const manual = Object.values(state.flags).filter(x => x.reportPr && !x.autoReported && String(x.reportFiledAt || x.reportedAt || '').startsWith(day)).length;
  if ((state.reportDays[day] || 0) + manual >= DAILY_LIMIT) return { result: 'draft', why: 'daily limit reached' };
  if (await breakerTripped(state)) return { result: 'draft', why: state.autoreportStopped };
  // ossf allows at most 4 open PRs for users without write access: filing a fifth fails, so keep it a draft.
  const open = await ghJson(`/search/issues?q=${encodeURIComponent(`repo:${UPSTREAM} is:pr is:open author:${FORK_OWNER}`)}`);
  if ((open.total_count || 0) >= MAX_OPEN_PRS) return { result: 'draft', why: `${open.total_count} open ossf PRs (limit ${MAX_OPEN_PRS})` };
  const found = await existingPr(f); if (found) { f.reportPr = found; return { result: 'skipped', why: `PR exists: ${found}` }; }
  const osv = osvDraft({ ...f, digest, gate: st, ruleHits: r.ruleHits, installFiles: r.installFiles, evidence: v.evidence, iocs: v.iocs, trigger: v.trigger, summary: [v.summary, so.verdict?.summary && `Second, independent model: ${so.verdict.summary}`].filter(Boolean).join(' ') });
  if (mode !== 'live') { log(`[autoreport dry] would report ${f.eco}:${f.name}@${f.version}`); return { result: 'dry-run', why: st.why }; }
  f.autoReported = true; f.reportedAt = new Date().toISOString(); // set before submitting: a crash must never cause a second report
  state.reportDays[day] = (state.reportDays[day] || 0) + 1;
  try { f.reportPr = await submit(f, osv, digest); }
  catch (e) { f.reportError = e.message; log('[autoreport] submission failed, not retried:', e.message); return { result: 'error', why: e.message }; }
  log(`[autoreport] reported ${f.eco}:${f.name}@${f.version} -> ${f.reportPr}`);
  return { result: 'reported', why: `${st.why}; ${so.why}`, pr: f.reportPr };
}
