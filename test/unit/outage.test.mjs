// Failure modes a customer hits on a bad day: registry down, OSV down, model quota used up. Clear words, never a crash,
// never a block, and nothing incomplete stays cached for good.
import test from 'node:test';
import assert from 'node:assert/strict';
import { state } from '../stubs/state.mjs';
const { scan } = await import('../../src/forge/runtime.js');
const { reviewFiles, summarize } = await import('../../src/forge/review.js');

const real = globalThis.fetch;
// OSV is always mocked here: a real OSV call that is slow or refused on some network made this test flaky.
const osvOk = (url, init) => /api\.osv\.dev/.test(String(url)) ? Promise.resolve(new Response(JSON.stringify({ vulns: [] }), { status: 200, headers: { 'content-type': 'application/json' } })) : real(url, init);
const down = pattern => (url, init) => pattern.test(String(url)) ? Promise.resolve(new Response('unavailable', { status: 503 })) : real(url, init);

test('registry down: Check failed with a plain reason, not cached, not blocking', async () => {
  state.fetch = (url, init) => /registry\.npmjs\.org/.test(String(url)) ? down(/./)(url, init) : osvOk(url, init);
  try {
    const r = await scan({ ecosystem: 'npm', name: 'left-pad', version: '1.3.0' });
    assert.equal(r.decision, 'error');
    assert.match(r.headline, /npm registry answered HTTP 503; this package was not checked/);
    assert.equal([...state.kv.keys()].filter(k => /left-pad/.test(k)).length, 0, 'an error is never cached');
    const review = await reviewFiles([{ path: 'package.json', before: '{}', after: JSON.stringify({ dependencies: { 'left-pad': '1.3.0' } }) }], { queue: { push: async () => {} } });
    assert.equal(review.decision, 'error', 'a registry outage is not "pending": that would hold the merge');
    assert.match(summarize(review), /npm registry answered HTTP 503/);
  } finally { state.fetch = null; }
});

test('package files not downloadable (CDN down): Check failed, never a silent Pass', async () => {
  state.fetch = (url, init) => /\.tgz/.test(String(url)) ? Promise.resolve(new Response('bad gateway', { status: 502 })) : osvOk(url, init);
  try {
    const r = await scan({ ecosystem: 'npm', name: 'left-pad', version: '1.3.0' });
    assert.equal(r.decision, 'error');
    assert.match(r.headline, /package files could not be downloaded/);
    assert.equal([...state.kv.keys()].filter(k => /left-pad/.test(k)).length, 0, 'an error is never cached');
  } finally { state.fetch = null; }
});

test('OSV down: code is still judged, result marked incomplete and re-checked after 15 minutes', async () => {
  state.fetch = down(/api\.osv\.dev/);
  try {
    const r = await scan({ ecosystem: 'npm', name: 'left-pad', version: '1.3.0' });
    assert.notEqual(r.decision, 'error');
    assert.equal(r.incomplete, 'osv');
    assert.ok(r.signals.some(s => /OSV\) not reachable/.test(s)));
    const again = await scan({ ecosystem: 'npm', name: 'left-pad', version: '1.3.0' });
    assert.equal(again.cached, true, 'fresh incomplete result is reused for a while (no hammering)');
    const k = [...state.kv.keys()].find(k => /left-pad/.test(k) && !k.startsWith('finding:'));
    state.kv.set(k, { ...state.kv.get(k), scannedAt: new Date(Date.now() - 16 * 60e3).toISOString() });
    state.fetch = osvOk;
    const later = await scan({ ecosystem: 'npm', name: 'left-pad', version: '1.3.0' });
    assert.ok(!later.cached, 'stale incomplete result is scanned again');
    assert.equal(later.incomplete, undefined);
  } finally { state.fetch = null; }
});

test('side checks (public, blind panel) leave the last AI share to merge checks', async () => {
  const { chat, sideChat, AI_CALLS_PER_DAY, AI_MERGE_RESERVE } = await import('../../src/forge/runtime.js');
  const k = `ai-calls:${new Date().toISOString().slice(0, 10)}`;
  const before = state.kv.get(k);
  const prevChat = state.chat;
  state.chat = async () => ({ choices: [{ message: { content: 'ok' } }], usage: { prompt_tokens: 10, completion_tokens: 10 } });
  try {
    state.kv.set(k, AI_CALLS_PER_DAY - AI_MERGE_RESERVE);
    await assert.rejects(sideChat({ model: 'claude-haiku-5-5', messages: [] }), /side checks used up/);
    await chat({ model: 'claude-haiku-5-5', messages: [] }); // the merge check may still call
    assert.equal(state.kv.get(k), AI_CALLS_PER_DAY - AI_MERGE_RESERVE + 1);
  } finally { state.chat = prevChat; before === undefined ? state.kv.delete(k) : state.kv.set(k, before); }
});

test('a routed package the AI could not review is a Warn, not a silent Pass', async () => {
  const { notJudged } = await import('../../src/forge/runtime.js');
  const r = notJudged({ decision: 'pass', incomplete: 'ai', triageScore: 6, judgeError: 'daily AI limit of 400 model calls reached' });
  assert.equal(r.decision, 'warn');
  assert.match(r.headline, /Not AI-reviewed yet.*AI quota/);
  assert.equal(notJudged({ decision: 'pass', incomplete: 'ai', triageScore: 0 }).decision, 'pass', 'nothing to review: stays Pass');
  assert.equal(notJudged({ decision: 'block', incomplete: 'ai', triageScore: 9 }).decision, 'block');
});
