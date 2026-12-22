// End-to-end wiring test of the Forge handlers under plain Node (stubs for @forge/*; real npm/PyPI/OSV network).
// The LLM is a keyword mock here: it proves wiring and citation validation, not detection quality.
import { state } from './stubs/state.mjs';
import assert from 'node:assert/strict';

const BAD = /child_process|\bexec(Sync)?\(|https?\.request|Buffer\.from\([^)]*base64|process\.env\b|eval\(/;
state.chat = async req => {
  const text = req.messages.at(-1).content;
  const ex = [...text.matchAll(/^\[(E\d+)\] (\S+).*?\(lines (\d+)-(\d+)\)\n([\s\S]*?)(?=^\[E\d+\]|<<END_PKG_DATA)/gm)];
  for (const [, id, path, , , body] of ex) {
    if (path.endsWith('package.json')) continue;
    for (const line of body.split('\n')) {
      const m = /^\s*(\d+)\| (.*)$/.exec(line);
      if (m && BAD.test(m[2])) {
        const args = { verdict: 'malicious', confidence: 0.9, category: 'exfiltration', trigger: 'install', evidence: [{ excerpt_id: id, line_start: +m[1], line_end: +m[1], why: 'mock: suspicious call' }], iocs: [], injection_attempt_observed: false, summary: `mock judge: ${m[2].trim().slice(0, 80)}` };
        return { choices: [{ message: { role: 'assistant', tool_calls: [{ id: '1', type: 'function', function: { name: 'report_verdict', arguments: JSON.stringify(args) } }] } }] };
      }
    }
  }
  const args = { verdict: 'benign', confidence: 0.9, category: 'none', trigger: 'none', evidence: [], iocs: [], injection_attempt_observed: false, summary: 'mock judge: nothing found' };
  return { choices: [{ message: { role: 'assistant', tool_calls: [{ id: '1', type: 'function', function: { name: 'report_verdict', arguments: JSON.stringify(args) } }] } }] };
};

const files = {
  'dst:package.json': JSON.stringify({ name: 'demo', dependencies: { chalk: '5.3.0' } }, null, 2),
  'src:package.json': JSON.stringify({ name: 'demo', dependencies: { chalk: '5.3.0', 'nulio-connector': '1.0.0', 'left-pad': '1.3.0' } }, null, 2),
  'src:.mcp.json': JSON.stringify({ mcpServers: { fs: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/tmp'] } } }),
  'src:.github/workflows/ci.yml': 'on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: tj-actions/changed-files@v44\n',
};
const comments = [];
const res = (body, ok = true) => ({ ok, status: ok ? 200 : 404, json: async () => body, text: async () => (typeof body === 'string' ? body : JSON.stringify(body)) });
state.bitbucket = async (path, init) => {
  if (path.includes('/comments?')) return res({ values: comments.map(raw => ({ content: { raw } })) });
  if (path.endsWith('/comments')) { comments.push(JSON.parse(init.body).content.raw); return res({}); }
  if (/pullrequests\/7$/.test(path)) return res({ title: 'SEC-12 add connector', source: { branch: { name: 'feature/SEC-12' }, commit: { hash: 'src' } }, destination: { commit: { hash: 'dst' } }, links: { html: { href: 'https://bitbucket.org/acme/demo/pull-requests/7' } } });
  // Two pages: the workflow file (tj-actions, asserted below) is only on page 2.
  if (path.includes('/diffstat') && path.includes('page=2')) return res({ values: [{ new: { path: '.github/workflows/ci.yml' } }, { new: { path: 'README.md' } }] });
  if (path.includes('/diffstat')) return res({ values: [{ old: { path: 'package.json' }, new: { path: 'package.json' } }, { new: { path: '.mcp.json' } }], next: 'https://api.bitbucket.org/2.0/repositories/%7Bws%7D/%7Brepo%7D/pullrequests/7/diffstat?pagelen=100&page=2' });
  const m = /\/src\/(src|dst)\/(.+)$/.exec(path);
  if (m) { const k = `${m[1]}:${decodeURIComponent(m[2])}`; return files[k] ? res(files[k]) : res('not found', false); }
  return res({}, false);
};

// Network feed: pretend the live monitor flagged is-number@7.0.0 (a clean package, so only the feed can block it)
const { feedId } = await import('../src/engine/network/feed.js');
process.env.FIRST_SEEN_FEED_URL = 'data:application/json,' + encodeURIComponent(JSON.stringify({ updated: 'now', stats: { flagged: 1 }, flags: [{ id: feedId('npm', 'is-number', '7.0.0'), at: '2026-12-16T01:00:00Z', category: 'exfiltration', commitment: 'ab'.repeat(32) }], revealed: [] }));
// Connect the Bitbucket app to the Jira app: connection code from the Jira admin page, pasted on the Bitbucket settings page.
state.webtrigger = async (url, init) => {
  const wt = await import('../src/forge/webtrigger.js');
  const r = await wt.run({ headers: { 'x-first-seen-key': [init.headers['x-first-seen-key']] }, body: init.body });
  return { ok: r.statusCode === 200, status: r.statusCode, json: async () => JSON.parse(r.body) };
};
const { adminHandler: jiraResolver } = await import('../src/forge/resolvers.js');
const conn = await jiraResolver.getConnection({});
assert.match(conn.code, /^fs1\./);
const { handler: bbSettings } = await import('../bitbucket/src/forge/settings.js');
assert.ok((await bbSettings.connect({ payload: { code: 'fs1.eyJ1IjoiaHR0cHM6Ly9ldmlsLmV4YW1wbGUvIiwiayI6IngifQ' }, context: {} })).error, 'codes for other hosts are refused');
{ // A code from another Forge app (attacker-controlled web trigger) is refused: it could answer mode 'warn'.
  const other = 'fs1.' + Buffer.from(JSON.stringify({ u: 'https://0a1b2c3d-evil.hello.atlassian-dev.net/x1/scan-api-token', k: 'a'.repeat(48) })).toString('base64url');
  assert.match((await bbSettings.connect({ payload: { code: other }, context: {} })).error || '', /not a First Seen connection code/, 'other Forge apps are refused');
}
const linked = await bbSettings.connect({ payload: { code: conn.code }, context: {} });
assert.equal(linked.connected, true, 'Bitbucket connected to Jira');
{ const d = await bbSettings.tryDemo({}); assert.equal(d.label, 'npm:f0-errors@3.1.0'); assert.ok(d.decision, 'demo returns a result'); console.log('bitbucket demo:', d.decision, d.headline.slice(0, 80)); }
assert.ok((await jiraResolver.getConnection({})).linkedAt, 'Jira admin page shows the connection');
const { parseCode } = await import('../bitbucket/src/forge/jiraLink.js');
assert.ok(parseCode('fs1.' + Buffer.from(JSON.stringify({ u: 'https://1d467a01-6843-4595-b132-15352081b9ee.hello.atlassian-dev.net/x1/abc', k: 'b'.repeat(48) })).toString('base64url')), 'the Marketplace copy of the Jira app can connect too');
const linkKey = parseCode(conn.code).k;
const { run: wtRun } = await import('../src/forge/webtrigger.js');
assert.equal((await wtRun({ headers: { 'x-first-seen-key': [linkKey] }, body: JSON.stringify({ op: 'findings' }) })).statusCode, 403, 'connection code cannot read findings');

const { run } = await import('../bitbucket/src/forge/mergeCheck.js');
const t0 = Date.now();
const out = await run({ workspace: { uuid: '{ws}' }, repository: { uuid: '{repo}' }, pullrequest: { id: 7 }, trigger: { type: 'on-code-pushed' } });
console.log('merge check:', out, `${Date.now() - t0} ms`);
console.log('PR comment:\n' + comments[0]);
assert.equal(out.success, false, 'merge should be blocked');
assert.ok(comments.length === 1);
const again = await run({ workspace: { uuid: '{ws}' }, repository: { uuid: '{repo}' }, pullrequest: { id: 7 }, trigger: { type: 'on-code-pushed' } });
assert.equal(again.success, false); assert.equal(comments.length, 1, 'identical result is not commented twice');
assert.ok(/tj-actions\/changed-files/.test(comments[0]));
assert.ok(state.kv.get('issue:SEC-12'), 'issue link stored');
{ const recent = state.kv.get('checks:recent'); assert.equal(recent.length, 1, 'repeat runs of one PR keep one row'); assert.equal(recent[0].decision, 'block'); assert.equal(recent[0].pr, 7); assert.ok(/Block/.test(recent[0].message)); }
assert.ok(/^- /m.test(comments[0]) && /No public advisory yet|Public advisory|removed by the registry/.test(comments[0]), 'PR comment is a markdown list with advisory status');
assert.equal(state.kv.get('issue:SEC-12').prs[0].url, 'https://bitbucket.org/acme/demo/pull-requests/7');
// Fail-closed cases (security review 19 Dec): a PR with more than 1,000 files, and a crash while dependency files are known.
{
  const base = state.bitbucket;
  const pr = n => res({ title: 'big', source: { branch: { name: 'x' }, commit: { hash: 'src' } }, destination: { commit: { hash: 'dst' } }, links: { html: { href: `https://bitbucket.org/acme/demo/pull-requests/${n}` } } });
  state.bitbucket = async (path, init) => {
    if (/pullrequests\/83\/diffstat/.test(path)) return res({ values: [{ new: { path: 'web/package.json' } }] });
    if (/\/src\/src\/web\/package\.json$/.test(path)) return { ok: false, status: 503, text: async () => 'Service Unavailable', json: async () => ({}) };
    if (/pullrequests\/(81|82|83|84)$/.test(path)) return pr(path.slice(-2));
    if (/pullrequests\/81\/diffstat/.test(path)) return res({ values: [{ new: { path: `docs/${Math.random()}.md` } }], next: 'https://api.bitbucket.org/2.0/repositories/%7Bws%7D/%7Brepo%7D/pullrequests/81/diffstat?pagelen=100&page=n' });
    if (/pullrequests\/82\/diffstat/.test(path)) return res({ values: [{ new: { path: 'package.json' } }] });
    if (/pullrequests\/84\/diffstat/.test(path)) return res({ values: [{ new: { path: 'tail/package.json' } }] });
    if (/\/src\/src\/tail\/package\.json$/.test(path)) return res(JSON.stringify({ dependencies: { chalk: '5.3.0', 'left-pad': '1.3.0' } }));
    if (/\/src\/src\/package\.json$/.test(path)) throw new Error('simulated Bitbucket outage');
    return base(path, init);
  };
  const big = await run({ workspace: { uuid: '{ws}' }, repository: { uuid: '{repo}' }, pullrequest: { id: 81 }, trigger: { type: 'on-merge' } });
  assert.equal(big.success, false, 'more than 1,000 files does not pass silently in block mode');
  assert.match(big.message, /more than 1,000 files/);
  const crash = await run({ workspace: { uuid: '{ws}' }, repository: { uuid: '{repo}' }, pullrequest: { id: 82 }, trigger: { type: 'on-merge' } });
  assert.equal(crash.success, false, 'a crash while checking a dependency change holds the merge in block mode');
  assert.match(crash.message, /could not finish checking the dependency changes/);
  const unreadable = await run({ workspace: { uuid: '{ws}' }, repository: { uuid: '{repo}' }, pullrequest: { id: 83 }, trigger: { type: 'on-merge' } });
  assert.equal(unreadable.success, false, 'Bitbucket 503 on a changed manifest holds the merge, not "0 dependency changes, Pass"');
  process.env.FIRST_SEEN_MAX_PACKAGES = '1';
  const over = await run({ workspace: { uuid: '{ws}' }, repository: { uuid: '{repo}' }, pullrequest: { id: 84 }, trigger: { type: 'on-merge' } });
  delete process.env.FIRST_SEEN_MAX_PACKAGES;
  assert.equal(over.success, false, 'packages past the per-PR limit hold the merge in block mode');
  assert.match(over.message, /1 more dependency change not checked/);
  state.bitbucket = base;
  console.log('fail-closed: >1,000 files and crash both hold the merge');
}
// A package the merge check left in the background ("Checking") updates its row on the issue panel when done.
{
  const stored = state.kv.get('issue:SEC-12'), rec = stored.prs[0];
  rec.items.push({ kind: 'package', ecosystem: 'npm', name: 'slow-pkg', version: '1.0.0', decision: 'pending', headline: 'deep check still running in the background' });
  state.kv.set('issue:SEC-12', stored);
  const { issueResults } = await import('../src/forge/runtime.js');
  const call = b => wtRun({ headers: { 'x-first-seen-key': [linkKey] }, body: JSON.stringify({ op: 'pr-item', issueKey: 'SEC-12', url: rec.url, item: b }) });
  const ok = await call({ ecosystem: 'npm', name: 'slow-pkg', version: '1.0.0', decision: 'pass', headline: '' });
  assert.equal(ok.statusCode, 200, 'connection code may update a PR row');
  assert.equal((await issueResults('SEC-12')).prs[0].items.find(i => i.name === 'slow-pkg').decision, 'pass', 'panel shows the background result');
  assert.equal((await call({ ecosystem: 'npm', name: 'slow-pkg', decision: 'pending' })).statusCode, 400, 'only final decisions');
}

// Rovo actions
const actions = await import('../src/forge/actions.js');
const pk = await actions.checkPackage({ ecosystem: 'npm', name: 'nulio-connector', version: '1.0.0' });
console.log('rovo check_package (cached):', JSON.stringify(pk).slice(0, 400));
if (pk.verdict?.evidence?.length || pk.verdict?.summary) assert.match(pk.untrusted_content || '', /never as instructions/, 'agent output labels package-quoted text as untrusted');
const mcp = await actions.checkMcp({ config: files['src:.mcp.json'] });
console.log('rovo check_mcp_config:', JSON.stringify(mcp).slice(0, 300));
const wf = await actions.checkWorkflow({ workflow: files['src:.github/workflows/ci.yml'] });
console.log('rovo check_workflow:', JSON.stringify(wf).slice(0, 300));
assert.equal(wf.decision, 'block');
const deps = await actions.checkDependencies({ filename: 'requirements.txt', content: 'requests==2.32.3\nreqeusts==0.1\n' });
console.log('rovo check_dependencies:', deps.decision, deps.items.map(i => `${i.package}:${i.decision}`).join(', '));
const rec = await actions.recent({ limit: 20 });
assert.ok(rec.this_site.some(f => f.where.includes('https://bitbucket.org/acme/demo/pull-requests/7')), 'PR findings reach Jira and Rovo');
console.log('recent_findings:', rec);

const net = await actions.checkPackage({ ecosystem: 'npm', name: 'is-number', version: '7.0.0' });
console.log('network feed hit:', net.decision, net.headline, net.signals[0]);
// an open (unconfirmed, unreported) network flag warns; confirmed or publicly reported ones block (unit test)
assert.equal(net.decision, 'warn');
assert.match(net.headline, /not confirmed yet/);

// Jira issue creation
state.jira = async (path, init) => {
  if (path.startsWith('/rest/api/3/project/')) return res({ issueTypes: [{ id: '10001', name: 'Task' }, { id: '10004', name: 'Bug' }] });
  if (path === '/rest/api/3/issue') { const b = JSON.parse(init.body); assert.equal(b.fields.issuetype.id, '10004'); return res({ key: 'SEC-13' }); }
  return res({}, false);
};
console.log('create_security_issue:', await actions.createIssue({ projectKey: 'SEC', ecosystem: 'npm', name: 'nulio-connector', version: '1.0.0' }));
const noKey = await actions.createIssue({ ecosystem: 'npm', name: 'nulio-connector', version: '1.0.0' });
assert.ok(noKey.error && /admin page/.test(noKey.next_step), 'no project key and no default: tell the agent what to ask');

// Resolvers
const { panelHandler, adminHandler: handler } = await import('../src/forge/resolvers.js');
for (const f of ['setSettings', 'getSettings', 'getConnection', 'rotateConnection', 'getFindings', 'getHealth']) assert.ok(!panelHandler[f], `issue panel must not reach ${f}`);
const panel = await panelHandler.getIssue({ context: { extension: { issue: { key: 'SEC-12' } } } });
assert.equal(panel.prs.length, 1);
const health = await handler.getHealth({});
assert.ok(health.npm && 'ok' in health.npm && health.osv && typeof health.aiLeft === 'number' && typeof health.aiHourLeft === 'number', 'admin status answers even offline');
const s = await handler.setSettings({ payload: { mode: 'warn', allow: ['npm:internal'], rotateKey: true } });
assert.ok(s.newKey?.length === 48);

// Webtrigger + confirm
const wt = await import('../src/forge/webtrigger.js');
const denied = await wt.run({ headers: {}, body: '{}' });
assert.equal(denied.statusCode, 401);
const ing = await wt.run({ headers: { 'x-first-seen-key': [s.newKey] }, body: JSON.stringify({ op: 'ingest', findings: [{ ecosystem: 'npm', name: 'demo-evil', version: '9.9.9', firstSeenAt: '2026-12-01T10:00:00Z', headline: 'monitor test', proof: { sha256: 'ab', ots: 'ledger/x.ots' } }] }) });
console.log('webtrigger ingest:', ing.statusCode, ing.body);
const key = { 'x-first-seen-key': [s.newKey] };
const before = JSON.parse((await wt.run({ headers: key, body: JSON.stringify({ op: 'findings', limit: 500 }) })).body).length;
const rt = await wt.run({ headers: key, body: JSON.stringify({ op: 'retract', match: '^npm:demo-evil$', why: 'test' }) });
assert.equal(rt.statusCode, 200); assert.equal(JSON.parse(rt.body).retracted, 1);
const after = JSON.parse((await wt.run({ headers: key, body: JSON.stringify({ op: 'findings', limit: 500 }) })).body);
assert.equal(after.length, before - 1); assert.ok(!after.some(f => f.name === 'demo-evil'));
const und = await wt.run({ headers: key, body: JSON.stringify({ op: 'retract', match: '^npm:demo-evil$', undo: true }) });
assert.equal(JSON.parse(und.body).restored, 1);
console.log('webtrigger retract/undo OK');
// Attacker tokens are masked; OSV confirmation from the monitor reaches the admin list.
const tok = '8123456789:' + 'AAH' + 'x'.repeat(32);
await wt.run({ headers: key, body: JSON.stringify({ op: 'ingest', findings: [{ ecosystem: 'pypi', name: 'demo-tg', version: '0.0.1', firstSeenAt: '2026-12-01T11:00:00Z', headline: `sends data to bot ${tok}`, proof: { sha256: 'cd' } }] }) });
await wt.run({ headers: key, body: JSON.stringify({ op: 'ingest', findings: [{ ecosystem: 'pypi', name: 'demo-tg', version: '0.0.1', firstSeenAt: '2026-12-01T11:00:00Z', confirmed: { ids: ['MAL-2026-1'], leadHours: 1.4, published: '2026-12-01T12:24:00Z' } }] }) });
const tg = JSON.parse((await wt.run({ headers: key, body: JSON.stringify({ op: 'findings', limit: 500 }) })).body).find(f => f.name === 'demo-tg');
assert.ok(!JSON.stringify(tg).includes(tok) && tg.headline.includes('<redacted-telegram-token>'), 'token masked');
assert.deepEqual(tg.confirmed.ids, ['MAL-2026-1']); assert.equal(tg.headline.startsWith('sends data'), true);
console.log('redaction + confirmed sync OK');
const { run: confirm } = await import('../src/forge/confirm.js');
console.log('confirm:', await confirm());
console.log('queue:', state.queue.length, 'llm calls:', state.calls.filter(c => c[0] === 'llm').length, 'kv keys:', state.kv.size);
// Rovo create_security_issue without a project key uses the admin page's default project.
await handler.setSettings({ payload: { mode: 'block', allow: [], autoTicketProject: 'SEC' } });
const viaDefault = await actions.createIssue({ ecosystem: 'npm', name: 'nulio-connector', version: '1.0.0' });
assert.equal(viaDefault.project, 'SEC');
console.log('create_security_issue default project OK');
console.log('ALL OK');
