import test from 'node:test';
import assert from 'node:assert/strict';
import { revGen, isStale, revsByName, freshPackument, RetryQueue } from '../../monitor/npm-fresh.mjs';

test('stale = missing or older revision than the feed announced', () => {
  assert.equal(revGen('12-abc'), 12);
  assert.equal(isStale(null, '3-x'), true);
  assert.equal(isStale({ _rev: '2-a' }, '3-x'), true);
  assert.equal(isStale({ _rev: '3-x' }, '3-x'), false);
  assert.equal(isStale({ _rev: '4-y' }, '3-x'), false);
  assert.equal(isStale({ _rev: '1-a' }, null), false, 'no rev known: trust the answer');
});

test('revsByName keeps the highest revision per name', () => {
  const m = revsByName([{ id: 'a', changes: [{ rev: '2-x' }] }, { id: 'a', changes: [{ rev: '5-y' }] }, { id: 'b', changes: [{ rev: '1-z' }] }, { id: 'a', changes: [{ rev: '3-q' }] }]);
  assert.equal(m.get('a'), '5-y'); assert.equal(m.get('b'), '1-z');
});

test('freshPackument: cdn, cache-bust, still stale', async () => {
  const calls = [];
  const mk = (first, busted) => async (n, bust) => { calls.push(bust || null); return bust ? busted : first; };
  assert.equal((await freshPackument('a', '3-x', mk({ _rev: '3-x' }, null))).how, 'cdn');
  const r = await freshPackument('a', '3-x', mk({ _rev: '2-a' }, { _rev: '3-x', v: 1 }));
  assert.equal(r.how, 'bust'); assert.equal(r.p.v, 1); assert.equal(calls.at(-1), '3-x');
  const s = await freshPackument('a', '3-x', mk(null, null));
  assert.equal(s.how, 'stale'); assert.equal(s.p, null);
  const t = await freshPackument('a', '3-x', mk({ _rev: '2-a', old: 1 }, null));
  assert.equal(t.how, 'stale'); assert.equal(t.p.old, 1, 'older copy still used for older recent versions');
});

test('RetryQueue: growing delays, then give up; bounded', () => {
  const q = new RetryQueue({ delays: [10, 20], max: 2 });
  assert.equal(q.add('a', '2-x', 0), true);
  assert.deepEqual(q.due(5), []); assert.equal(q.due(10)[0].name, 'a');
  assert.equal(q.add('a', '2-x', 10), true);
  assert.equal(q.due(29).length, 0); assert.equal(q.due(30).length, 1);
  assert.equal(q.add('a', '2-x', 30), false, 'tries used up'); assert.equal(q.size, 0);
  q.add('b', '1', 0); q.add('b', '1', 5); q.add('c', '1', 0);
  assert.equal(q.add('d', '1', 0), true, 'full: a new name evicts the item closest to giving up');
  assert.equal(q.size, 2); assert.equal(q.rev('b'), null, 'b (2 tries) evicted'); assert.equal(q.evicted, 1);
});

test('RetryQueue: a newer revision is a new publish and gets its tries back (@clanxdev2027/baileys 2.0.5 -> 2.0.6, 19 Dec)', () => {
  const q = new RetryQueue({ delays: [10, 20], max: 10 });
  assert.equal(q.add('x', '3-a', 0), true); assert.equal(q.add('x', '3-a', 10), true);
  assert.equal(q.add('x', '4-b', 12), true, 'new rev: retried again'); assert.equal(q.rev('x'), '4-b');
  assert.equal(q.add('x', '4-b', 30), true); assert.equal(q.add('x', '4-b', 60), false);
});
