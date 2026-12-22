// Review a set of changed files (from a pull request or pasted by a user): packages, MCP servers, workflows.
import { changedPackages, kindOf, mcpServers, actionRefs, newOutsideSources } from '../engine/index.js';
import { scan, withTimeout, egressCount } from './runtime.js';

// A lockfile update can change hundreds of entries. Cached and network-feed hits answer in milliseconds; deep scans run
// CONCURRENCY at a time, and whatever is left when the budget runs out goes to the background queue (decision pending).
// 1,000 matches the merge check's file limit; in block mode anything left over holds the merge (security review 19 Dec:
// 300 harmless packages in front of a bad one used to turn its Block into a non-blocking Warn).
export const MAX_PACKAGES = 1000;
const CONCURRENCY = 12;
// Forge counts ~100 outbound requests per invocation (resolvers and the merge check have no longer timeout). A fresh scan
// needs a few (registry document, tarball, OSV, sometimes a second registry or the judge's extra files): reserve PER_SCAN
// per scan in flight and keep ~25 for the caller's own requests (Bitbucket diff/files, Jira link, PR comment).
const PER_SCAN = 5;
const EGRESS_BUDGET = 75;
// A fetch refused by a platform or registry rate limit is retried in the background. A registry that is down is reported
// as 'Check failed' (never blocking) instead: pending would hold the merge until the registry comes back.
const RETRYABLE = /egress|request limit|429|too many requests/i;
const rank = { block: 3, warn: 2, error: 1, pass: 0, pending: 1 };

/** files: [{path, before, after}] → {decision, items[]} */
export async function reviewFiles(files, { context = {}, budgetMs = 20000, queue = null, egressBudget = EGRESS_BUDGET, maxPackages = Number(process.env.FIRST_SEEN_MAX_PACKAGES) || MAX_PACKAGES } = {}) {
  const pkgs = [], other = [];
  for (const f of files) {
    const kind = kindOf(f.path);
    if (!kind) continue;
    if (kind === 'mcp') {
      for (const s of mcpServers(f.after || '{}')) {
        if (s.name) pkgs.push({ ecosystem: s.ecosystem, name: s.name, version: s.version, file: f.path, source: `MCP server "${s.server}"`, issues: s.issues });
        else if (s.issues?.length) other.push({ kind: 'mcp', file: f.path, title: `MCP server "${s.server}"`, decision: s.issues.some(i => /shell|secret/.test(i)) ? 'warn' : 'pass', signals: s.issues });
      }
    } else if (kind === 'actions') {
      const before = new Set(actionRefs(f.before || '').map(a => a.ref));
      const clean = [];
      for (const a of actionRefs(f.after || '')) {
        if (before.has(a.ref) && !a.issues.some(i => i.severity === 'block')) continue;
        if (!a.issues.length) { clean.push(a.ref); continue; }
        other.push({ kind: 'action', file: f.path, line: a.line, title: a.ref, decision: a.issues.some(i => i.severity === 'block') ? 'block' : 'warn', signals: a.issues.map(i => i.why) });
      }
      // Say that new clean action references were checked too, so the workflow is not silently skipped.
      if (clean.length) other.push({ kind: 'action', file: f.path, title: clean.length > 3 ? `${clean.length} GitHub Actions` : clean.join(', '), decision: 'pass', signals: ['GitHub Actions from trusted publishers or pinned to a commit; no known compromised tag'] });
    } else {
      pkgs.push(...changedPackages(f.path, f.before, f.after));
      for (const o of newOutsideSources(f.path, f.before, f.after)) other.push({ kind: 'source', file: f.path, title: o.name, decision: 'warn', signals: [o.why] });
    }
  }
  const all = [...new Map(pkgs.map(p => [`${p.ecosystem}:${p.name}@${p.version}`, p])).values()];
  const unique = all.slice(0, maxPackages);
  const started = Date.now();
  const deadline = started + budgetMs - 1000;
  const later = [];
  const pend = p => { later.push(p); return { ...p, decision: 'pending', headline: 'deep check still running in the background' }; };
  const finish = (p, r) => {
    const extra = p.issues?.length ? { signals: [...(r.signals || []), ...p.issues] } : {};
    const decision = r.decision === 'pass' && p.issues?.some(i => /secret|shell/.test(i)) ? 'warn' : r.decision;
    return { ...r, ...extra, decision, file: p.file, source: p.source };
  };
  const results = new Array(unique.length);
  let next = 0, inFlight = 0, wake = [];
  const base = egressCount();
  const mayFetch = () => egressCount() - base + (inFlight + 1) * PER_SCAN <= egressBudget;
  const done = () => { inFlight--; const w = wake; wake = []; w.forEach(f => f()); };
  const worker = async () => {
    while (next < unique.length) {
      const idx = next++, p = unique[idx];
      let r = null;
      for (;;) {
        const left = deadline - Date.now();
        if (left <= 500) break;
        let deep = false, refused = false;
        const gate = () => { if (!mayFetch()) { refused = true; return false; } deep = true; inFlight++; return true; };
        r = await withTimeout(scan({ ...p, context }, { mayFetch: gate }), left, null);
        if (deep) done();
        // Out of budget while other scans are still running: wait for one to finish (it frees its reservation), then retry.
        if (!(refused && inFlight > 0)) break;
        await new Promise(res => { wake.push(res); setTimeout(res, Math.max(0, deadline - Date.now())); });
      }
      results[idx] = r && !(r.decision === 'error' && RETRYABLE.test(String(r.error || ''))) ? finish(p, r) : pend(p);
    }
  };
  await Promise.all(Array.from({ length: Math.min(CONCURRENCY, unique.length) }, worker));
  // Hand unfinished packages to the background worker in batches (a queue push takes at most 50 events).
  if (queue) for (let i = 0; i < later.length; i += 50) await queue.push(later.slice(i, i + 50).map(item => ({ body: { item, context } })));
  if (all.length > unique.length) other.push({ kind: 'limit', file: 'this pull request', title: `${all.length - unique.length} more dependency change${all.length - unique.length === 1 ? '' : 's'}`, decision: 'warn', signals: [`not checked: First Seen checks at most ${maxPackages} changed packages per pull request; split it to check the rest`] });
  const items = [...results.map(r => ({ kind: 'package', ...r })), ...other];
  const decision = items.reduce((d, i) => rank[i.decision] > rank[d] ? i.decision : d, 'pass');
  return { decision, items, ms: Date.now() - started, egress: egressCount() - base };
}

/** allowWhere: where an admin allows a false positive (Jira admin page when connected, else Bitbucket workspace settings). */
// Public help page (docs/HELP.md); same link as in the Jira panel and admin page.
export const HELP_URL = 'https://github.com/lb2002/first-seen-public/blob/main/docs/HELP.md';

// Package-influenced text (AI summary, reasons, archive paths, names) goes into a Markdown PR comment under the app's
// name: no links, images or formatting from it, and no backtick that closes a code span (security review 19 Dec).
const mdCode = v => String(v ?? '').replace(/[`\r\n]/g, "'").slice(0, 300);
const mdText = v => String(v ?? '').replace(/[\r\n]+/g, ' ').replace(/([\\`*_[\]()<>#!|~])/g, '\\$1').replace(/\b(h)(ttps?):\/\//gi, (m, h, rest) => `${h === 'H' ? 'HXX' : 'hxx'}${rest.slice(2)}://`).slice(0, 600);
export function summarize(review, { allowWhere = 'Workspace settings > First Seen' } = {}) {
  // Same words as the Jira panel, admin page and Rovo: Block, Warn, Pass.
  const icon = { block: '⛔', warn: '⚠️', pass: '✅', pending: '⏳', error: '❔' };
  const word = { block: 'Block', warn: 'Warn', pass: 'Pass', pending: 'Checking', error: 'Check failed' };
  const count = d => review.items.filter(i => i.decision === d).length;
  const tally = ['block', 'warn', 'pending', 'error', 'pass'].filter(d => count(d)).map(d => `${count(d)} ${word[d].toLowerCase()}`).join(', ');
  const lines = [`### ${icon[review.decision] || ''} First Seen: ${word[review.decision] || review.decision}`, '',
    `${review.items.length} dependency change${review.items.length === 1 ? '' : 's'} in this pull request: ${tally}.`, ''];
  const sorted = review.items.sort((a, b) => rank[b.decision] - rank[a.decision]);
  const passes = sorted.filter(i => i.decision === 'pass'), pending = sorted.filter(i => i.decision === 'pending');
  const shown = sorted.filter(i => !(i.decision === 'pass' && passes.length > 5) && !(i.decision === 'pending' && pending.length > 5));
  for (const i of shown) {
    const title = i.kind === 'package' ? `\`${mdCode(`${i.ecosystem}:${i.name}@${i.version || '?'}`)}\`` : `\`${mdCode(i.title)}\``;
    const said = i.headline || i.signals?.[0] || i.error;
    lines.push(`- ${icon[i.decision] || ''} **${word[i.decision] || i.decision}** ${title} in \`${mdCode(i.file)}\`${i.source && i.source !== 'dependency' ? ` (${mdText(i.source)})` : ''}: ${said ? mdText(said) : (i.decision === 'pass' ? 'no malicious behaviour found in the code' : i.decision === 'pending' ? 'deep check still running' : '')}`);
    for (const e of (i.verdict?.evidence || []).slice(0, 3)) lines.push(`    - \`${mdCode(`${e.path}:${e.from}`)}\` ${mdText(e.why)}`);
    if (i.known?.length) lines.push(`    - Public advisory: ${i.known.map(k => k.id).join(', ')}`);
    else if (i.kind === 'package' && i.removedByRegistry) lines.push('    - Already removed by the registry.');
    else if (i.kind === 'package' && i.network) lines.push(i.network.reported ? `    - No public advisory yet: flagged by the First Seen live monitor and publicly reported (${i.network.reported}).`
      : i.decision === 'block' ? '    - No public advisory yet: provisionally blocked by the First Seen live monitor (a hard code fact and a judge agree; the flag is timestamped). It is released if the flag is withdrawn, and drops to a warning after 7 days without confirmation.'
      : '    - No public advisory yet: flagged by the First Seen live monitor, not confirmed yet (the flag is timestamped).');
    // Only when code was cited: a missing package or version is a registry fact, not something read in the code (live PR 6, 19 Dec).
    else if (i.kind === 'package' && (i.decision === 'block' || i.decision === 'warn') && i.verdict?.evidence?.length) lines.push('    - No public advisory yet: First Seen found this by reading the code.');
  }
  if (pending.length > 5) lines.push(`- ⏳ **Checking** ${pending.length} packages: the deep check finishes in the background; retry the merge in a minute.`);
  if (passes.length > 5) lines.push(`- ✅ **Pass** ${passes.length} ${shown.length ? 'other ' : ''}packages: no malicious behaviour found.`);
  if (review.items.some(i => i.verdict?.evidence?.length)) lines.push('', '_First Seen reads the package code itself. Every quoted line was checked against the real archive._');
  const bad = review.items.filter(i => i.decision === 'block' || i.decision === 'warn');
  if (bad.length) {
    const pkgs = bad.filter(i => i.kind === 'package' && i.version).map(i => `\`${mdCode(`${i.ecosystem}:${i.name}${i.ecosystem === 'pypi' ? '==' : '@'}${i.version}`)}\``);
    lines.push('', '**Next step**');
    if (bad.some(i => i.decision === 'block')) lines.push('- Remove the package from this pull request (or go back to the last version you used before). If it was already installed on a laptop or CI runner, rotate the secrets that machine can reach.');
    else lines.push('- Read the cited lines before you merge. A warning does not block the merge.');
    lines.push(`- False positive? An admin allows exactly this version${pkgs.length ? ` (${pkgs.join(', ')})` : ''} in ${allowWhere}, then press Merge again: the check re-runs.`);
    lines.push(`- What each result means and what to do during outages: [First Seen help](${HELP_URL}).`);
  }
  return lines.join('\n');
}

/** One short line on the public-advisory state of a package result, for the Jira issue panel (judge walk 19 Dec: the
 *  panel showed "Known malware (MAL-…)" for old malware but said nothing for a block with no advisory, which is the
 *  whole point of First Seen). Empty for passes. */
export function advisoryNote(i) {
  if (!i || (i.kind && i.kind !== 'package')) return '';
  if (i.known?.length) return `Public advisory: ${i.known.map(k => k.id).join(', ')}`;
  if (i.removedByRegistry) return 'Already removed by the registry.';
  if (i.decision !== 'block' && i.decision !== 'warn') return '';
  if (i.network) return i.network.reported ? `No public advisory yet: flagged by the First Seen live monitor and publicly reported (${i.network.reported}).` : 'No public advisory yet: flagged by the First Seen live monitor (timestamped).';
  // Only when the code was actually read and cited: a registry fact ("does not exist publicly", "version not on the
  // registry") is not a code finding (SEC-1 jest PR, 19 Dec).
  return i.verdict?.evidence?.length ? 'No public advisory yet: First Seen found this by reading the code.' : '';
}
