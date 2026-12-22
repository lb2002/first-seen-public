// Bitbucket side of the Jira connection (see src/forge/link.js): pull request results go to the First Seen Jira app,
// the Jira admin page's merge check mode and allow list come back and are cached for the next check.
import { fetch } from '@forge/api';
import { kvs } from '@forge/kvs';
import { getSettings, setSettings, withTimeout } from './runtime.js';

// Only the First Seen Jira app's own web trigger: the host of a Forge web trigger is the app id, so a code made by any
// other Forge app (an attacker's, which could answer mode 'warn' and its own allow list) is refused (security review 19 Dec).
// FIRST_SEEN_JIRA_APP_IDS (comma-separated) adds the ids of other First Seen Jira apps, such as the Marketplace copy.
// 1d467a01… is the Marketplace copy ("First Seen Malware Check"): judges may install either Jira app.
const JIRA_APP_IDS = ['40876ed7-60aa-4523-b5e8-397bf15fd809', '1d467a01-6843-4595-b132-15352081b9ee', ...String(process.env.FIRST_SEEN_JIRA_APP_IDS || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean)];
const TRIGGER = /^https:\/\/([a-z0-9-]+)\.hello\.atlassian-dev\.net\/[A-Za-z0-9/_-]+$/;
const isOurTrigger = u => JIRA_APP_IDS.includes(TRIGGER.exec(u)?.[1]);

export function parseCode(code) {
  const m = /^fs1\.([A-Za-z0-9_-]+)$/.exec(String(code || '').trim());
  if (!m) return null;
  try {
    const { u, k } = JSON.parse(Buffer.from(m[1], 'base64url').toString('utf8'));
    return isOurTrigger(u) && /^[0-9a-f]{48}$/.test(k) ? { u, k } : null;
  } catch { return null; }
}

async function call(link, body, ms = 6000) {
  const go = async () => {
    const r = await fetch(link.u, { method: 'POST', headers: { 'content-type': 'application/json', 'x-first-seen-key': link.k }, body: JSON.stringify(body) });
    return r.ok ? r.json() : { error: `HTTP ${r.status}` };
  };
  try { return await withTimeout(go(), ms, { error: 'timeout' }); } catch (e) { return { error: String(e.message || e).slice(0, 120) }; }
}

async function adopt(remote) {
  if (!remote?.settings) return;
  const cur = await getSettings();
  await setSettings({ ...cur, mode: remote.settings.mode === 'warn' ? 'warn' : 'block', allow: remote.settings.allow || [], syncedAt: new Date().toISOString() });
}

export const getLink = () => kvs.get('jira-link');

export async function connect(code, workspace) {
  const link = parseCode(code);
  if (!link) return { error: 'This is not a First Seen connection code. Copy it from Jira: Settings > Apps > First Seen > Connect Bitbucket.' };
  const res = await call(link, { op: 'ping', workspace });
  if (!res?.ok) return { error: `Jira did not accept the code (${res?.error || 'no answer'}). Create a new code on the Jira admin page and try again.` };
  await kvs.set('jira-link', { ...link, connectedAt: new Date().toISOString() });
  await adopt(res);
  return { ok: true };
}

export async function disconnect() { await kvs.delete('jira-link'); return { ok: true }; }

/** Pull the Jira admin's current mode and allow list before a scan, so a version allowed a minute ago passes on the
 *  very next merge attempt. Short timeout; on failure the cached settings are used. */
export async function syncSettings() {
  const link = await getLink();
  if (!link) return;
  await adopt(await call(link, { op: 'ping', sync: true }, 2500));
}

/** Send one pull request result to Jira; never throws, never blocks the merge check for long. */
export async function pushPr(issueKey, pr) {
  const link = await getLink();
  if (!link) return { skipped: 'not connected' };
  const res = await call(link, { op: 'link-pr', issueKey, pr }, 4000);
  await adopt(res);
  return res;
}

/** A package that the merge check left in the background is done: update its row on the Jira issue panel. */
export async function pushPrItem(issueKey, url, item) {
  const link = await getLink();
  if (!link || !issueKey || !url) return { skipped: true };
  return call(link, { op: 'pr-item', issueKey, url, item }, 4000);
}
