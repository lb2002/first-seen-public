// Resolvers for the Jira issue panel and the admin page.
// Two separate resolver functions: the issue panel (any user who can see an issue) must not reach the admin
// functions (API key, mode/allow list, Bitbucket connection code). Forge binds invoke() to the module's own
// resolver function, so the panel can only call what panelHandler defines. The admin page is shown to Jira admins only.
import ResolverPkg from '@forge/resolver';
// CJS interop: with "type": "module" the Forge bundler hands us module.exports, not exports.default
const Resolver = ResolverPkg.default ?? ResolverPkg;
import { scan, findings, getSettings, setSettings, isAllowed, allowEntry, issueResults, withTimeout, networkFeed, chat, sideChat, slim, aiBudgetLeft, AI_CALLS_PER_DAY, aiHourSpent, AI_USD_PER_HOUR, egressFetch, cacheKey, stale } from './runtime.js';
import { kvs } from '@forge/kvs';
import api, { route } from '@forge/api';
import { scanPackage } from '../engine/index.js';
import { connectionCode } from './link.js';

const ECOSYSTEMS = ['npm', 'pypi', 'crates', 'rubygems', 'openvsx', 'huggingface'];
import { createIssue } from './actions.js';

const panel = new Resolver();
const resolver = new Resolver(); // admin page

panel.define('getIssue', async ({ context }) => {
  const key = context.extension?.issue?.key;
  return { issueKey: key, ...(await issueResults(key)) };
});

// Blind checks bypass the shared cache and cost up to 2 model calls each: cached per version (7 days) and capped per
// user and day, so one Jira user cannot use up the site's AI budget that merge checks need (security review 19 Dec).
const BLIND_PER_USER_DAY = 20, BLIND_TTL_MS = 7 * 864e5;
panel.define('checkPackage', async ({ payload, context }) => {
  const item = { ecosystem: ECOSYSTEMS.includes(payload.ecosystem) ? payload.ecosystem : 'npm', name: String(payload.name || '').trim(), version: payload.version?.trim() || undefined };
  // Blind check: ignore OSV and the First Seen network and judge the code alone, to show what First Seen says
  // on day one about malware that is public by now. Not cached and not recorded as a finding.
  if (payload.blind) {
    const bk = item.version ? cacheKey(item.ecosystem, item.name, item.version).replace(/^scan:/, 'blind:') : null;
    const hit = bk ? await kvs.get(bk) : null;
    if (hit && !stale(hit) && Date.now() - Date.parse(hit.scannedAt || 0) < BLIND_TTL_MS) return { ...hit, blind: true, cached: true };
    const uk = `blind-user:${String(context?.accountId || 'anon').replace(/[^A-Za-z0-9:-]/g, '')}:${new Date().toISOString().slice(0, 10)}`;
    const n = (await kvs.get(uk)) || 0;
    if (n >= BLIND_PER_USER_DAY) return { ...item, decision: 'error', headline: `You reached today's limit of ${BLIND_PER_USER_DAY} blind checks (they always run the AI review). Normal checks still work.` };
    await kvs.set(uk, n + 1);
    const r = await withTimeout(scanPackage(item, { chat: sideChat, skipOsv: true }).then(x => ({ ...slim(x), blind: true })), 24000, null);
    if (r?.version && !r.judgeError && r.decision !== 'error') await kvs.set(cacheKey(item.ecosystem, r.name || item.name, r.version).replace(/^scan:/, 'blind:'), r);
    return r || { decision: 'pending', headline: 'Still checking, try again in a minute.' };
  }
  const r = await withTimeout(scan({ ...item, context: { kind: 'jira-panel' } }), 24000, null);
  return r || { decision: 'pending', headline: 'Still checking, try again in a minute.' };
});

// Onboarding: show a real block without setting anything up. Cached per site after the first run (one model call at most).
resolver.define('tryDemo', async () => (await withTimeout(scan({ ecosystem: 'npm', name: 'f0-errors', version: '3.1.0', context: { kind: 'admin-demo' } }), 24000, null)) || { ecosystem: 'npm', name: 'f0-errors', version: '3.1.0', decision: 'pending', headline: 'Still reading the package, press the button again in a minute.' });

// Defense in depth (security review 19 Dec): Forge shows the admin page to Jira admins only, and the calls that hand out
// a secret or change what the merge check does also ask Jira whether the caller is an admin. Fail closed: only a clear
// "yes" runs the call. A Jira hiccup (timeout, 5xx, rate limit) is asked once more, then the call refuses with a retry
// message. A missing user consent is rethrown so Forge shows its own "Allow access" prompt.
export async function callerIsAdmin({ tries = 2 } = {}) {
  for (let i = 0; i < tries; i++) {
    try {
      const r = await api.asUser().requestJira(route`/rest/api/3/mypermissions?permissions=ADMINISTER`, { headers: { accept: 'application/json' } });
      if (r?.ok) {
        const have = (await r.json().catch(() => null))?.permissions?.ADMINISTER?.havePermission;
        if (typeof have === 'boolean') return have;
      } else if (r && (r.status === 401 || r.status === 403)) return false;
    } catch (e) {
      if (/NEEDS_AUTHENTICATION|consent/i.test(String(e?.name || '') + String(e?.message || '') + String(e?.code || ''))) throw e;
    }
  }
  return null;
}
const NOT_ADMIN = { error: 'Only Jira administrators can do this on the First Seen admin page.' };
const NOT_CONFIRMED = { error: 'Could not confirm your admin permission with Jira. Nothing was changed: try again in a moment.' };
const adminOnly = fn => async req => {
  const ok = await callerIsAdmin();
  return ok === true ? fn(req) : ok === false ? NOT_ADMIN : NOT_CONFIRMED;
};

resolver.define('getConnection', adminOnly(async () => connectionCode()));
resolver.define('rotateConnection', adminOnly(async () => connectionCode({ rotate: true })));

resolver.define('getFindings', async () => {
  const { allow } = await getSettings();
  return (await findings(100)).map(f => ({ ...f, allowed: isAllowed(allow, f.ecosystem, f.name, f.version) }));
});

// One-click false-positive handling: allows exactly this version (a later release of the same package is still checked).
resolver.define('allowFinding', adminOnly(async ({ payload }) => {
  const eco = String(payload.ecosystem || ''), name = String(payload.name || ''), version = String(payload.version || '');
  if (!ECOSYSTEMS.includes(eco) || !name || !version) return { error: 'need ecosystem, name and version' };
  const s = await getSettings();
  const entry = allowEntry(eco, name, version);
  const allow = payload.undo ? (s.allow || []).filter(a => a !== entry) : [...new Set([...(s.allow || []), entry])].slice(0, 200);
  await setSettings({ ...s, allow });
  return { allow };
}));

resolver.define('getNetwork', async () => {
  const f = await networkFeed();
  if (!f) return null;
  return { updated: f.updated, stats: f.stats, open: f.flags?.length || 0, revealed: (f.revealed || []).slice(-25).reverse() };
});

// Status for the admin: can First Seen reach what it needs right now, and how much AI budget is left. Three small requests.
resolver.define('getHealth', async () => {
  const ping = async (url, init) => { const t = Date.now(); try { const r = await withTimeout(egressFetch(url, init), 5000, null); return r ? { ok: r.ok, status: r.status, ms: Date.now() - t } : { ok: false, status: 'timeout' }; } catch (e) { return { ok: false, status: String(e?.message || e).slice(0, 80) }; } };
  const [npm, osv, feed, aiLeft, hourSpent] = await Promise.all([
    ping('https://registry.npmjs.org/left-pad', { headers: { accept: 'application/vnd.npm.install-v1+json' } }),
    ping('https://api.osv.dev/v1/query', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ package: { name: 'left-pad', ecosystem: 'npm' }, version: '1.3.0' }) }),
    networkFeed().catch(() => null), aiBudgetLeft(), aiHourSpent(),
  ]);
  return { npm, osv, feedUpdated: feed?.updated || null, aiLeft, aiCap: AI_CALLS_PER_DAY, aiHourLeft: Math.max(0, Math.round((AI_USD_PER_HOUR - hourSpent) / AI_USD_PER_HOUR * 100)) };
});

resolver.define('getSettings', async () => {
  const s = await getSettings();
  return { mode: s.mode, allow: s.allow || [], hasApiKey: !!s.apiSecret, autoTicketProject: s.autoTicketProject || '', publicCheck: !!s.publicCheck, aiLeft: await aiBudgetLeft(), aiCap: AI_CALLS_PER_DAY };
});

resolver.define('setSettings', adminOnly(async ({ payload }) => {
  const cur = await getSettings();
  const next = { ...cur, mode: payload.mode === 'warn' ? 'warn' : 'block', allow: (payload.allow || []).map(s => s.trim()).filter(Boolean).slice(0, 200), autoTicketProject: /^[A-Z][A-Z0-9]{1,9}$/.test(String(payload.autoTicketProject || '').trim().toUpperCase()) ? String(payload.autoTicketProject).trim().toUpperCase() : '', publicCheck: !!payload.publicCheck };
  if (payload.rotateKey) next.apiSecret = [...crypto.getRandomValues(new Uint8Array(24))].map(b => b.toString(16).padStart(2, '0')).join('');
  await setSettings(next);
  return { mode: next.mode, allow: next.allow, hasApiKey: !!next.apiSecret, autoTicketProject: next.autoTicketProject, publicCheck: next.publicCheck, aiLeft: await aiBudgetLeft(), aiCap: AI_CALLS_PER_DAY, newKey: payload.rotateKey ? next.apiSecret : undefined };
}));

resolver.define('createIssue', async ({ payload }) => createIssue(payload));

export const panelHandler = panel.getDefinitions();
export const adminHandler = resolver.getDefinitions();
