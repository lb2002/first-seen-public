// Run with the Forge stubs: node --import ./test/stubs/register.mjs --test test/unit/autoticket.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { state } from '../stubs/state.mjs';
import { setSettings } from '../../src/forge/runtime.js';
import { linkPr } from '../../src/forge/link.js';

const pr = (decision, issue = '') => ({ issueKey: issue, pr: { url: 'https://bitbucket.org/first-seen/demo/pull-requests/7', title: 'Add bot ' + issue, decision,
  items: [{ kind: 'package', ecosystem: 'npm', name: '@corexium/xbails', version: '0.0.7', decision, headline: 'Sends WhatsApp session to a remote server', evidence: [{ path: 'index.js', from: 12, why: 'posts creds.json' }] }] } });

test('blocked PR without an issue opens one Jira ticket in the chosen project, once', async () => {
  const created = [];
  state.jira = async (path, init) => {
    if (/\/project\/SEC$/.test(path)) return new Response(JSON.stringify({ issueTypes: [{ id: '1', name: 'Task' }, { id: '2', name: 'Bug' }] }));
    if (/\/rest\/api\/3\/issue$/.test(path) && init?.method === 'POST') { created.push(JSON.parse(init.body)); return new Response(JSON.stringify({ key: 'SEC-9' }), { status: 201 }); }
    return new Response('{}', { status: 404 });
  };
  await setSettings({ mode: 'block', allow: [] });
  assert.equal((await linkPr(pr('block'))).ticket, null, 'off without a project');
  await setSettings({ mode: 'block', allow: [], autoTicketProject: 'SEC' });
  const r = await linkPr(pr('block'));
  assert.deepEqual(r.ticket, { key: 'SEC-9' });
  assert.equal(created.length, 1);
  assert.equal(created[0].fields.issuetype.id, '2');
  assert.match(created[0].fields.summary, /npm:@corexium\/xbails@0\.0\.7/);
  assert.ok(created[0].fields.labels.includes('first-seen'));
  assert.deepEqual((await linkPr(pr('block'))).ticket, { key: 'SEC-9', existing: true });
  assert.equal(created.length, 1, 'same PR does not get a second ticket');
  assert.equal((await linkPr(pr('warn'))).ticket, null, 'warn opens no ticket');
  assert.equal((await linkPr(pr('block', 'SEC-1'))).ticket, null, 'PR that names an issue links to it instead');
});

test('automatic tickets are capped per day (a leaked connection code cannot flood the project)', async () => {
  const { AUTO_TICKETS_PER_DAY } = await import('../../src/forge/link.js');
  let n = 0;
  state.jira = async (path, init) => {
    if (/\/project\/SEC$/.test(path)) return new Response(JSON.stringify({ issueTypes: [{ id: '2', name: 'Bug' }] }));
    if (/\/rest\/api\/3\/issue$/.test(path) && init?.method === 'POST') return new Response(JSON.stringify({ key: `SEC-${100 + ++n}` }), { status: 201 });
    return new Response('{}', { status: 404 });
  };
  await setSettings({ mode: 'block', allow: [], autoTicketProject: 'SEC' });
  state.kv.set(`autoticket-day:${new Date().toISOString().slice(0, 10)}`, AUTO_TICKETS_PER_DAY - 1);
  const one = p => { const x = pr('block'); x.pr.url = `https://bitbucket.org/first-seen/demo/pull-requests/${p}`; return linkPr(x); };
  assert.ok((await one(501)).ticket?.key, 'last ticket of the day is created');
  assert.match((await one(502)).ticket?.error || '', /daily limit/, 'then the cap holds');
  assert.equal(n, 1);
});
