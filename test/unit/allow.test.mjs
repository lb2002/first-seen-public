import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseAllow, isAllowed, allowEntry, setSettings, scan } from '../../src/forge/runtime.js';
import { summarize } from '../../src/forge/review.js';

test('allow list: one version, every version, pypi ==, scoped npm, bare name = npm', () => {
  assert.deepEqual(parseAllow('npm:@scope/pkg@1.2.3'), { ecosystem: 'npm', name: '@scope/pkg', version: '1.2.3' });
  assert.deepEqual(parseAllow('pypi:requests==2.32.3'), { ecosystem: 'pypi', name: 'requests', version: '2.32.3' });
  assert.deepEqual(parseAllow('@scope/pkg'), { ecosystem: 'npm', name: '@scope/pkg', version: null });
  const allow = ['npm:left-pad@1.3.0', 'pypi:our-lib', 'internal-tool'];
  assert.ok(isAllowed(allow, 'npm', 'left-pad', '1.3.0'));
  assert.ok(!isAllowed(allow, 'npm', 'left-pad', '1.3.1'), 'a one-version entry must not allow a later (possibly hijacked) release');
  assert.ok(isAllowed(allow, 'pypi', 'our-lib', '9.9.9'));
  assert.ok(isAllowed(allow, 'npm', 'internal-tool', '1.0.0'));
  assert.ok(!isAllowed(allow, 'pypi', 'left-pad', '1.3.0'));
  assert.equal(allowEntry('pypi', 'x', '1.0'), 'pypi:x==1.0');
  assert.equal(allowEntry('npm', '@a/b', '2.0.0'), 'npm:@a/b@2.0.0');
});

test('scan passes an allowed version without reading it', async () => {
  await setSettings({ mode: 'block', allow: ['npm:definitely-not-fetched-xyz@1.0.0'] });
  const r = await scan({ ecosystem: 'npm', name: 'definitely-not-fetched-xyz', version: '1.0.0' });
  assert.equal(r.decision, 'pass'); assert.ok(r.allowListed);
  await setSettings({ mode: 'block', allow: [] });
});

test('PR comment tells the developer what to do and where to allow a false positive', () => {
  const md = summarize({ decision: 'block', items: [{ kind: 'package', ecosystem: 'npm', name: 'evil', version: '1.0.0', file: 'package.json', decision: 'block', headline: 'steals tokens' }] }, { allowWhere: 'Jira admin page' });
  assert.match(md, /\*\*Next step\*\*/);
  assert.match(md, /Remove the package/);
  assert.match(md, /\(`npm:evil@1\.0\.0`\) in Jira admin page/);
  assert.doesNotMatch(summarize({ decision: 'pass', items: [{ kind: 'package', ecosystem: 'npm', name: 'ok', version: '1.0.0', file: 'package.json', decision: 'pass' }] }), /Next step/);
});

test('a new workflow with only clean actions is listed as checked, not skipped', async () => {
  const { reviewFiles } = await import('../../src/forge/review.js');
  const r = await reviewFiles([{ path: '.github/workflows/ci.yml', before: '', after: 'jobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/setup-node@v4\n' }]);
  const a = r.items.find(i => i.kind === 'action');
  assert.equal(a.decision, 'pass');
  assert.match(a.title, /actions\/checkout@v4, actions\/setup-node@v4/);
  assert.match(summarize(r), /✅ \*\*Pass\*\* `actions\/checkout@v4, actions\/setup-node@v4` in `.github\/workflows\/ci.yml`/);
});

test('allow list: typos are recognised, real entries pass', async () => {
  const { validAllow } = await import('../../src/forge/runtime.js');
  for (const ok of ['npm:left-pad@1.3.0', 'pypi:requests==2.32.3', '@scope/pkg', 'crates:serde', 'internal-tool']) assert.ok(validAllow(ok), ok);
  for (const bad of ['hello world', 'nmp:left-pad@1.0.0', 'left pad', 'npm:x@1 2']) assert.ok(!validAllow(bad), bad);
});

test('merge check message: says whether it blocks, how many, and what to do', async () => {
  const { checkMessage } = await import('../../bitbucket/src/forge/mergeCheck.js');
  const items = [{ kind: 'package', name: 'a', version: '1.0.0', decision: 'block', headline: 'steals tokens' }, { kind: 'package', name: 'b', version: '2.0.0', decision: 'block', headline: 'x' }];
  assert.match(checkMessage({ decision: 'block', items }, { mode: 'block' }), /Block a@1\.0\.0 \(and 1 more\): steals tokens Next step: remove it/);
  assert.match(checkMessage({ decision: 'block', items }, { mode: 'warn' }), /Not blocking: First Seen is in warn-only mode/);
  assert.match(checkMessage({ decision: 'warn', items: [{ ...items[0], decision: 'warn', incomplete: 'ai' }] }), /AI review was not available.*Not blocking\. Read the cited lines/);
  assert.match(checkMessage({ decision: 'error', items: [{ kind: 'package', name: 'c', version: '1', decision: 'error', error: 'registry timeout' }] }), /Check failed c@1: registry timeout Not blocking\. It runs again on the next push\./);
});

test('advisoryNote: no-advisory block, known advisory, pass', async () => {
  const { advisoryNote } = await import('../../src/forge/review.js');
  assert.equal(advisoryNote({ kind: 'package', decision: 'block', verdict: { evidence: [{ path: 'index.js', from: 8 }] } }), 'No public advisory yet: First Seen found this by reading the code.');
  assert.equal(advisoryNote({ kind: 'package', decision: 'warn', signals: ['Package does not exist publicly'] }), '');
  assert.equal(advisoryNote({ kind: 'package', decision: 'block', known: [{ id: 'MAL-2026-1' }] }), 'Public advisory: MAL-2026-1');
  assert.equal(advisoryNote({ kind: 'package', decision: 'pass' }), '');
  assert.equal(advisoryNote({ kind: 'action', decision: 'block' }), '');
});

test('admin resolvers ask Jira whether the caller is an admin; anything but a clear yes refuses', async () => {
  const { adminHandler } = await import('../../src/forge/resolvers.js');
  const { state: st } = await import('../stubs/state.mjs');
  const prev = st.jira;
  const perm = have => async path => /mypermissions/.test(String(path)) ? new Response(JSON.stringify({ permissions: { ADMINISTER: { havePermission: have } } })) : new Response('{}', { status: 404 });
  const run = (fn, payload = {}) => adminHandler[fn]({ payload, context: {} });
  st.jiraPerms = true;
  try {
    st.jira = perm(false);
    assert.match((await run('setSettings', { mode: 'warn', allow: [] }))?.error || '', /Only Jira administrators/);
    assert.match((await run('getConnection'))?.error || '', /Only Jira administrators/);
    assert.match((await run('allowFinding', { ecosystem: 'npm', name: 'x', version: '1.0.0' }))?.error || '', /Only Jira administrators/);
    st.jira = perm(true);
    assert.equal((await run('setSettings', { mode: 'block', allow: [] }))?.mode, 'block');
    let calls = 0;
    st.jira = async () => { calls++; return new Response('nope', { status: 500 }); };
    const r = await run('setSettings', { mode: 'warn', allow: [] });
    assert.match(r?.error || '', /Could not confirm your admin permission/, 'Jira cannot answer: fail closed');
    assert.equal(calls, 2, 'asked Jira once more before refusing');
    assert.notEqual((await import('../../src/forge/runtime.js').then(m => m.getSettings())).mode, 'warn', 'nothing was changed');
    assert.match((await run('getConnection'))?.error || '', /Could not confirm/);
    st.jira = async () => { throw new Error('socket hang up'); };
    assert.match((await run('allowFinding', { ecosystem: 'npm', name: 'x', version: '1.0.0' }))?.error || '', /Could not confirm/, 'a thrown network error also refuses');
    let n = 0;
    st.jira = async (path) => (n++ === 0 ? new Response('busy', { status: 429 }) : perm(true)(path));
    assert.equal((await run('setSettings', { mode: 'block', allow: [] }))?.mode, 'block', 'one retry recovers from a single hiccup');
    st.jira = async () => new Response('{}', { status: 403 });
    assert.match((await run('setSettings', { mode: 'block', allow: [] }))?.error || '', /Only Jira administrators/, '403 = not an admin');
  } finally { st.jira = prev; st.jiraPerms = false; }
});
