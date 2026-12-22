// Bitbucket custom merge check: scans what the pull request changes and blocks the merge on malware.
import api, { route, assumeTrustedRoute, routeFromAbsolute } from '@forge/api';
import { Queue } from '@forge/events';
import { kindOf } from '../engine/index.js';
import { reviewFiles, summarize, advisoryNote } from './review.js';
import { getSettings, ISSUE_KEY } from './runtime.js';
import { pushPr, getLink, syncSettings } from './jiraLink.js';
import { kvs } from '@forge/kvs';

// The workspace settings page lists the last checks, so an admin can see the check really runs
// (an empty list after opening a PR means the check is not enabled in that repository).
export async function record(entry) {
  try {
    const prev = (await kvs.get('checks:recent')) || [];
    const key = `${entry.repo}#${entry.pr}`;
    await kvs.set('checks:recent', [{ ...entry, at: new Date().toISOString() }, ...prev.filter(e => `${e.repo}#${e.pr}` !== key)].slice(0, 10));
  } catch (e) { console.error('record check failed', e); }
}

const queue = new Queue({ key: 'scan-queue' });
const bb = (strings, ...vals) => api.asApp().requestBitbucket(route(strings, ...vals));

// Forge's route`` refuses any value with a '/', so a lockfile in a subfolder (monorepos:
// apps/web/package-lock.json) made the whole check fail. Encode each segment, refuse '..'.
export function srcPath(path) {
  const segs = String(path || '').split('/').filter(Boolean);
  if (!segs.length || segs.some(s => s === '.' || s === '..' || s.includes('\\'))) return null;
  return segs.map(encodeURIComponent).join('/');
}

async function fileAt(ws, repo, hash, path) {
  const rel = srcPath(path);
  if (!hash || !rel) return null;
  const base = route`/2.0/repositories/${ws}/${repo}/src/${hash}/`;
  const r = await api.asApp().requestBitbucket(assumeTrustedRoute(base.value + rel));
  if (r.ok) return r.text();
  // 404 = the file does not exist on that side (added or deleted in this PR). Any other answer (503, 429, 401) means we could
  // not read it: throw, so the fail-closed path holds the merge instead of checking "0 dependency changes" and passing.
  if (r.status === 404) return null;
  throw new Error(`Bitbucket answered HTTP ${r.status} for ${path}`);
}

/** The one-line merge check status Bitbucket shows next to the Merge button. Says what was found, whether it blocks, and what to do. */
export function checkMessage(review, { mode = 'block' } = {}) {
  const items = review.items || [];
  if (review.decision === 'pass') return `First Seen: Pass. ${items.length === 1 ? '1 dependency change' : `${items.length} dependency changes`} checked, nothing malicious.`;
  if (review.decision === 'pending') return 'First Seen: Checking. The deep check is still running in the background; retry the merge in a minute.';
  const same = items.filter(i => i.decision === review.decision);
  const worst = same[0];
  const label = worst ? (worst.kind === 'package' ? `${worst.name}@${worst.version}` : worst.title) : '';
  const more = same.length > 1 ? ` (and ${same.length - 1} more)` : '';
  const why = String(worst?.headline || worst?.signals?.[0] || worst?.error || '').slice(0, 260);
  const limited = worst?.incomplete === 'ai' ? ' The AI review was not available, so this comes from the code rules; it is checked again after 15 minutes.' : '';
  const word = review.decision === 'block' ? 'Block' : review.decision === 'warn' ? 'Warn' : 'Check failed';
  const tail = review.decision === 'block'
    ? (mode === 'block' ? ' Next step: remove it, or if this is a false positive an admin allows this exact version; see the PR comment.' : ' Not blocking: First Seen is in warn-only mode. Remove it before you merge; see the PR comment.')
    : review.decision === 'warn' ? ' Not blocking. Read the cited lines in the PR comment before you merge.'
    : ' Not blocking. It runs again on the next push.';
  return `First Seen: ${word} ${label}${more}: ${why}${limited}${tail}`.slice(0, 500);
}

export async function run(event) {
  const ws = event.workspace.uuid, repo = event.repository.uuid, id = event.pullrequest.id;
  const trigger = event.trigger?.type || 'on-merge';
  let pr = null;
  let depFiles = 0; // dependency/MCP/workflow files known to be in the PR (decides fail-open vs fail-closed on errors)
  const done = async (decision, result) => {
    await record({ repo: pr?.destination?.repository?.full_name || event.repository.full_name || '', pr: id, url: pr?.links?.html?.href || null, title: String(pr?.title || '').slice(0, 120), decision, message: result.message });
    return result;
  };
  try {
    const synced = syncSettings().catch(() => null); // runs while the PR and diff are fetched
    pr = await (await bb`/2.0/repositories/${ws}/${repo}/pullrequests/${id}`).json();
    const src = pr.source?.commit?.hash, dst = pr.destination?.commit?.hash;
    // Big pull requests (monorepos, mass renames) list more than 100 files: follow the pages, up to 1,000 files.
    const changed = [];
    let stat = await (await bb`/2.0/repositories/${ws}/${repo}/pullrequests/${id}/diffstat?pagelen=100`).json();
    let truncated = false;
    for (let page = 1; ; page++) {
      changed.push(...(stat.values || []));
      if (!stat.next) break;
      if (page >= 10) { truncated = true; break; }
      stat = await (await api.asApp().requestBitbucket(routeFromAbsolute(stat.next))).json();
    }
    const touched = changed.filter(v => kindOf(v.new?.path || v.old?.path || ''));
    depFiles = touched.length;
    // Over 1,000 changed files the rest is never listed, so a lockfile could hide behind 1,000 other files
    // (security review 19 Dec). In block mode that must not pass silently.
    if (truncated) {
      const { mode } = await getSettings();
      const msg = `First Seen: this pull request changes more than 1,000 files, so not every file could be listed and checked.${mode === 'block' ? ' Split it into smaller pull requests, or an admin switches First Seen to warn-only for this merge.' : ' Not blocking (warn-only mode): check its dependency changes by hand.'}`;
      if (mode === 'block') return done('error', { success: false, message: msg });
      if (!touched.length) return done('warn', { success: true, message: msg });
    }
    const files = await Promise.all(touched.map(async v => ({ path: v.new?.path || v.old?.path, before: await fileAt(ws, repo, dst, v.old?.path), after: await fileAt(ws, repo, src, v.new?.path) })));
    if (!files.length) return done('pass', { success: true, message: 'First Seen: Pass. No dependency, MCP or workflow changes in this pull request.' });
    await synced;
    const issueKey = ISSUE_KEY.exec(`${pr.source?.branch?.name || ''} ${pr.title || ''}`)?.[1] || null;
    const context = { kind: 'bitbucket-pr', pr: pr.links?.html?.href, title: pr.title, issueKey };
    const review = await reviewFiles(files, { context, queue, budgetMs: trigger === 'on-merge' ? 20000 : 22000 });
    // Jira gets the result (issue panel, findings, Rovo) and sends back the admin's mode and allow list.
    const jira = await pushPr(issueKey, { url: pr.links?.html?.href, title: pr.title, decision: review.decision, items: review.items.map(i => ({ kind: i.kind, ecosystem: i.ecosystem, name: i.name || i.title, version: i.version, decision: i.decision, headline: i.headline || i.signals?.[0], advisory: advisoryNote(i), evidence: i.verdict?.evidence?.slice(0, 2) })) });
    if (trigger === 'on-code-pushed' && review.decision !== 'pass' && review.decision !== 'pending') {
      // Only Block/Warn get a comment (a 'still checking' comment would be noise; the check status says it).
      // One comment per distinct result: skip if an identical First Seen summary is already on the PR (every push re-runs the check).
      const ticket = jira?.ticket?.key ? `\n\nJira: ${jira.ticket.key} was opened for this blocked pull request (First Seen auto-ticket).` : '';
      const allowWhere = (await getLink()) ? 'Jira with one click (Settings > Apps > First Seen > Findings > "Allow this version")' : 'Bitbucket: Workspace settings > First Seen > Allow list';
      const raw = summarize(review, { allowWhere }) + ticket;
      const prev = await bb`/2.0/repositories/${ws}/${repo}/pullrequests/${id}/comments?pagelen=50&sort=-created_on`;
      const same = prev.ok ? ((await prev.json()).values || []).some(c => !c.deleted && c.content?.raw === raw) : false;
      if (!same) await api.asApp().requestBitbucket(route`/2.0/repositories/${ws}/${repo}/pullrequests/${id}/comments`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ content: { raw } }) });
    }
    const settings = await getSettings();
    // Packages past the per-PR limit were never checked: in block mode they hold the merge, like a PR over 1,000 files.
    const overLimit = review.items.find(i => i.kind === 'limit');
    if (overLimit && settings.mode === 'block' && review.decision !== 'block') return done('error', { success: false, message: `First Seen: ${overLimit.title} not checked (limit per pull request). Split the pull request, or an admin switches First Seen to warn-only for this merge.` });
    const blocked = review.decision === 'block' && settings.mode === 'block';
    // A Warn must not let the merge through while other packages are still being checked (tech review 19 Dec).
    const stillChecking = review.items.filter(i => i.decision === 'pending').length;
    let message = checkMessage(review, { mode: settings.mode });
    if (stillChecking && review.decision !== 'pending' && !blocked) message = `${message} Still checking ${stillChecking} package${stillChecking > 1 ? 's' : ''}: the merge waits until ${stillChecking > 1 ? 'they finish' : 'it finishes'}.`.slice(0, 1000);
    return done(review.decision, { success: !blocked && review.decision !== 'pending' && !stillChecking, message });
  } catch (e) {
    console.error('merge check failed', e);
    const why = String(e.message || e).slice(0, 120);
    // Fail closed only when the PR is known to change dependency, MCP or workflow files and the
    // workspace is in block mode: otherwise a crash (or a crafted file that makes a parser throw)
    // would wave malware through. PRs without such files, and warn-only mode, stay fail-open.
    let mode = 'block';
    try { mode = (await getSettings()).mode; } catch { /* keep block */ }
    if (depFiles && mode === 'block') return done('error', { success: false, message: `First Seen could not finish checking the dependency changes (${why}). The merge waits: push again or retry the merge in a minute.` });
    return done('error', { success: true, message: `First Seen could not finish the check (${why}). Not blocking.` });
  }
}
