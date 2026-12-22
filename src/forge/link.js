// Jira side of the Bitbucket connection. The two First Seen apps cannot share storage (Forge does not allow
// Bitbucket and Jira scopes in one app), so the Bitbucket app sends each pull request result to this app's
// web trigger with a connection code from the admin page, and gets the admin's merge check mode and allow list back.
import api, { webTrigger, route } from '@forge/api';
import { kvs } from '@forge/kvs';
import { createHash } from 'node:crypto';
import { getSettings, setSettings, linkIssue, savePrItem, recordFinding, ISSUE_KEY } from './runtime.js';

const hex = n => [...crypto.getRandomValues(new Uint8Array(n))].map(b => b.toString(16).padStart(2, '0')).join('');

/** Connection code shown on the admin page: the web trigger URL plus a secret that only allows ping and link-pr. */
export async function connectionCode({ rotate = false } = {}) {
  const s = await getSettings();
  if (!s.linkSecret || rotate) { s.linkSecret = hex(24); await setSettings(s); }
  const u = await webTrigger.getUrl('scan-api');
  const lastPr = await kvs.get('last-pr-check').catch(() => null);
  return { code: 'fs1.' + Buffer.from(JSON.stringify({ u, k: s.linkSecret })).toString('base64url'), linkedAt: s.linkedAt || null, linkedFrom: s.linkedFrom || null, lastPr: lastPr || null };
}

const settingsForBitbucket = s => ({ mode: s.mode === 'warn' ? 'warn' : 'block', allow: (s.allow || []).slice(0, 200) });

/** op ping: the Bitbucket settings page checks the code and pulls the settings; the merge check pulls them before each scan. */
export async function ping(body) {
  const s = await getSettings();
  // sync: the merge check only pulls the current mode and allow list before it scans (no change to the link record).
  if (!body.sync) { s.linkedAt = new Date().toISOString(); s.linkedFrom = String(body.workspace || '').slice(0, 100) || null; await setSettings(s); }
  return { ok: true, settings: settingsForBitbucket(s) };
}

/** op link-pr: one pull request result from the merge check. Shows on the issue panel and in findings / Rovo. */
export async function linkPr(body) {
  const pr = body.pr || {};
  if (typeof pr.url !== 'string' || !/^https:\/\/bitbucket\.org\//.test(pr.url)) return { error: 'pr.url must be a bitbucket.org link' };
  // Keep at most 50 items, worst first: on a big lockfile a Block must never be the one that is cut off.
  const sev = { block: 0, warn: 1, error: 2, pending: 3, pass: 4 };
  const all = Array.isArray(pr.items) ? pr.items : [];
  const items = [...all].sort((a, b) => (sev[a?.decision] ?? 2) - (sev[b?.decision] ?? 2)).slice(0, 50).map(i => ({
    kind: String(i.kind || ''), ecosystem: i.ecosystem ? String(i.ecosystem) : undefined, name: String(i.name || '').slice(0, 214), version: i.version ? String(i.version).slice(0, 100) : undefined,
    decision: ['block', 'warn', 'pass', 'pending', 'error'].includes(i.decision) ? i.decision : 'error', headline: String(i.headline || '').slice(0, 400), advisory: String(i.advisory || '').slice(0, 300),
    evidence: (Array.isArray(i.evidence) ? i.evidence : []).slice(0, 2).map(e => ({ path: String(e.path || ''), from: Number(e.from) || 0, why: String(e.why || '').slice(0, 300), lines: (e.lines || []).slice(0, 6).map(l => String(l).slice(0, 200)) })),
  }));
  const rec = { url: pr.url, title: String(pr.title || '').slice(0, 200), decision: ['block', 'warn', 'pass', 'pending', 'error'].includes(pr.decision) ? pr.decision : 'error', at: new Date().toISOString(), total: all.length, items };
  const issueKey = ISSUE_KEY.exec(String(body.issueKey || ''))?.[1];
  // The admin setup checklist ticks "merge check runs" once the first pull request result arrives.
  await kvs.set('last-pr-check', { at: rec.at, url: rec.url, title: rec.title, decision: rec.decision }).catch(() => {});
  if (issueKey) await linkIssue(issueKey, rec);
  for (const i of items) if (i.kind === 'package' && i.version && (i.decision === 'block' || i.decision === 'warn'))
    await recordFinding({ ecosystem: i.ecosystem, name: i.name, version: i.version, scannedAt: rec.at, decision: i.decision, headline: i.headline }, { kind: 'bitbucket-pr', pr: rec.url, title: rec.title, issueKey: issueKey || null });
  // Never let ticket creation break the merge check response.
  const ticket = !issueKey && rec.decision === 'block' ? await autoTicket(rec).catch(e => ({ error: String(e?.message || e).slice(0, 200) })) : null;
  return { ok: true, linked: !!issueKey, ticket, settings: settingsForBitbucket(await getSettings()) };
}

/** op pr-item: a package the merge check handed to the background ("Checking") is done. Update that one row of the
 *  pull request on the issue panel, so the panel turns Pass/Block without another push. */
export async function updatePrItem(body) {
  const issueKey = ISSUE_KEY.exec(String(body.issueKey || ''))?.[1];
  const it = body.item || {};
  if (!issueKey || typeof body.url !== 'string' || !/^https:\/\/bitbucket\.org\//.test(body.url) || !it.name) return { error: 'issueKey, a bitbucket.org url and item.name are required' };
  const decision = ['block', 'warn', 'pass', 'error'].includes(it.decision) ? it.decision : null;
  if (!decision) return { error: 'item.decision must be block, warn, pass or error' };
  const row = { ecosystem: String(it.ecosystem || 'npm').slice(0, 20), name: String(it.name).slice(0, 214), version: it.version ? String(it.version).slice(0, 100) : undefined, decision, headline: String(it.headline || '').slice(0, 400), advisory: String(it.advisory || '').slice(0, 300),
    evidence: (Array.isArray(it.evidence) ? it.evidence : []).slice(0, 2).map(e => ({ path: String(e.path || ''), from: Number(e.from) || 0, why: String(e.why || '').slice(0, 300), lines: (e.lines || []).slice(0, 6).map(l => String(l).slice(0, 200)) })) };
  await savePrItem(issueKey, body.url, row);
  if (row.version && (decision === 'block' || decision === 'warn'))
    await recordFinding({ ecosystem: row.ecosystem, name: row.name, version: row.version, scannedAt: new Date().toISOString(), decision, headline: row.headline }, { kind: 'bitbucket-pr', pr: body.url, issueKey });
  return { ok: true };
}

const KEY = /^[A-Z][A-Z0-9]{1,9}$/;
const adf = lines => ({ type: 'doc', version: 1, content: lines.filter(Boolean).map(t => ({ type: 'paragraph', content: [{ type: 'text', text: String(t).slice(0, 2000) }] })) });

/** A blocked pull request with no Jira issue gets one, once per PR, in the project the admin chose (Teamwork: security
 *  and the PR author see the same ticket; Jira Automation can route it by the first-seen label). Off unless a project is set. */
export const AUTO_TICKETS_PER_DAY = Number(process.env.FIRST_SEEN_AUTO_TICKETS_PER_DAY) || 20;
export async function autoTicket(rec, { request = (path, init) => api.asApp().requestJira(path, init), store = kvs } = {}) {
  const s = await getSettings();
  const projectKey = String(s.autoTicketProject || '');
  if (!KEY.test(projectKey)) return null;
  const seenKey = 'autoticket:' + createHash('sha256').update(rec.url).digest('hex');
  const seen = await store.get(seenKey);
  if (seen) return { key: seen, existing: true };
  // At most AUTO_TICKETS_PER_DAY new tickets a day: a leaked connection code must not be able to flood the project.
  const dayKey = `autoticket-day:${new Date().toISOString().slice(0, 10)}`;
  const today = (await store.get(dayKey)) || 0;
  if (today >= AUTO_TICKETS_PER_DAY) return { error: `daily limit of ${AUTO_TICKETS_PER_DAY} automatic tickets reached` };
  const proj = await (await request(route`/rest/api/3/project/${projectKey}`)).json();
  const types = (proj.issueTypes || []).filter(t => !t.subtask);
  const type = types.find(t => /bug/i.test(t.name)) || types.find(t => /task/i.test(t.name)) || types[0];
  if (!type) return { error: `no issue type in ${projectKey}` };
  const bad = rec.items.filter(i => i.decision === 'block');
  const body = { fields: {
    project: { key: projectKey }, issuetype: { id: type.id }, labels: ['first-seen', 'supply-chain', 'blocked-pr'],
    summary: `[First Seen] Merge blocked: ${bad.map(i => `${i.ecosystem ? i.ecosystem + ':' : ''}${i.name}${i.version ? '@' + i.version : ''}`).join(', ') || rec.title}`.slice(0, 250),
    description: adf([`Pull request: ${rec.url}${rec.title ? ` (${rec.title})` : ''}`, ...bad.flatMap(i => [`${i.ecosystem || ''}:${i.name}@${i.version || ''}: ${i.headline}`, ...i.evidence.map(e => `  ${e.path}:${e.from}: ${e.why}`)]),
      'Next step: remove or pin the package in the pull request, then check whether it was installed on any developer machine or CI runner.', 'Created automatically by First Seen when the Bitbucket merge check blocked this pull request.']),
  } };
  const res = await request(route`/rest/api/3/issue`, { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json' }, body: JSON.stringify(body) });
  const j = await res.json();
  if (!res.ok) return { error: 'Jira refused the issue', details: j.errors || j.errorMessages };
  await store.set(seenKey, j.key);
  await store.set(dayKey, today + 1);
  return { key: j.key };
}
