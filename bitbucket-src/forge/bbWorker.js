// Bitbucket queue consumer: finishes a deep check the merge check could not fit into its time or request budget,
// then updates that package's row on the linked Jira issue (panel turns Pass/Block without another push).
import { kvs } from '@forge/kvs';
import { scan } from './runtime.js';
import { pushPrItem } from './jiraLink.js';
import { advisoryNote } from './review.js';

export async function run(event) {
  const { item, context } = event.body || event.payload || {};
  if (!item?.name) return;
  const r = await scan({ ...item, context });
  let sent = null;
  if (r && context?.kind === 'bitbucket-pr' && context.issueKey && context.pr)
    sent = await pushPrItem(context.issueKey, context.pr, { ecosystem: item.ecosystem, name: item.name, version: r.version || item.version, decision: r.decision, headline: r.headline || r.signals?.[0] || r.error || '', advisory: advisoryNote({ kind: 'package', ...r }), evidence: r.verdict?.evidence?.slice(0, 2) });
  // Breadcrumb for the workspace settings page: shows that background checks run and whether Jira took the result.
  const prev = (await kvs.get('worker:last')) || { count: 0 };
  await kvs.set('worker:last', { at: new Date().toISOString(), count: (prev.count || 0) + 1, pkg: `${item.ecosystem}:${item.name}`, decision: r?.decision || null, jira: sent ? (sent.error ? `error: ${String(sent.error).slice(0, 120)}` : sent.ok ? 'ok' : sent.skipped ? 'not connected' : JSON.stringify(sent).slice(0, 120)) : 'not sent' });
}
