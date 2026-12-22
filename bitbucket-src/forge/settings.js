// Resolver for the Bitbucket workspace settings page: connect to Jira, or set the merge check mode locally.
import ResolverPkg from '@forge/resolver';
import { getSettings, setSettings, validAllow } from './runtime.js';
import { connect, disconnect, getLink } from './jiraLink.js';
import { kvs } from '@forge/kvs';
import { reviewFiles } from './review.js';
const Resolver = ResolverPkg.default ?? ResolverPkg;
const resolver = new Resolver();

const state = async (ctx) => {
  // Four storage reads in parallel, not one after another (the page waits for this call).
  const [s, link, worker, recent] = await Promise.all([getSettings(), getLink(), kvs.get('worker:last'), kvs.get('checks:recent')]);
  return { connected: !!link, connectedAt: link?.connectedAt || null, mode: s.mode, allow: s.allow || [], syncedAt: s.syncedAt || null, worker: worker || null, recent: recent || [], workspace: ctx?.workspaceId || ctx?.extension?.workspace?.uuid || null };
};
resolver.define('getState', ({ context }) => state(context));
resolver.define('connect', async ({ payload, context }) => {
  const r = await connect(payload.code, context?.workspaceId || context?.extension?.workspace?.uuid);
  return r.ok ? state() : r;
});
resolver.define('disconnect', async () => { await disconnect(); return state(); });
resolver.define('setMode', async ({ payload }) => {
  if (await getLink()) return { error: 'Connected to Jira: change the mode on the First Seen admin page in Jira.' };
  const s = await getSettings();
  await setSettings({ ...s, mode: payload.mode === 'warn' ? 'warn' : 'block' });
  return state();
});
resolver.define('setAllow', async ({ payload }) => {
  if (await getLink()) return { error: 'Connected to Jira: change the allow list on the First Seen admin page in Jira.' };
  const s = await getSettings();
  const lines = (payload.allow || []).map(x => String(x).trim()).filter(Boolean);
  const good = lines.filter(x => validAllow(x));
  await setSettings({ ...s, allow: good.slice(0, 200) });
  // Say which lines were dropped instead of silently losing them.
  return { ...(await state()), ignored: lines.filter(x => !validAllow(x)).slice(0, 5), ignoredCount: lines.length - good.length };
});
// "See a real block": runs the merge check's own review on a package.json that adds npm f0-errors 3.1.0
// (a real malicious package), so an admin sees a result before any pull request exists.
resolver.define('tryDemo', async () => {
  try {
    const review = await reviewFiles([{ path: 'package.json', before: '{"dependencies":{}}', after: '{"dependencies":{"f0-errors":"3.1.0"}}' }], { context: { kind: 'bitbucket-demo' }, budgetMs: 18000 });
    const i = review.items[0] || {};
    return { decision: i.decision || review.decision, incomplete: i.incomplete || null, label: `npm:${i.name || 'f0-errors'}@${i.version || '3.1.0'}`, headline: i.headline || i.signals?.[0] || i.error || '', evidence: (i.verdict?.evidence || []).slice(0, 3).map(e => ({ path: e.path, from: e.from, why: e.why })) };
  } catch (e) { return { decision: 'error', label: 'npm:f0-errors@3.1.0', headline: `The check failed: ${String(e.message || e).slice(0, 160)}`, evidence: [] }; }
});
export const handler = resolver.getDefinitions();
