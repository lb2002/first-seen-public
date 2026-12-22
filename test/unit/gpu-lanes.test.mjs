import { test } from 'node:test';
import assert from 'node:assert/strict';
import { GpuLanes } from '../../monitor/gpu-lanes.mjs';

const sleep = ms => new Promise(r => setTimeout(r, ms));
const lane = (ms, out = []) => async req => { out.push(req.id); await sleep(ms); return { ok: req.id }; };

test('one lane: one call at a time, new packages (prio 0) first', async () => {
  const order = []; const g = new GpuLanes([lane(20, order)]);
  const ps = [g.chat({ id: 'a' }, 1), g.chat({ id: 'b' }, 1), g.chat({ id: 'c' }, 0)];
  await Promise.all(ps);
  assert.deepEqual(order, ['a', 'c', 'b']);
});

test('two lanes run two calls at once', async () => {
  const g = new GpuLanes([lane(200), lane(200)]);
  const t0 = Date.now();
  await Promise.all(['a', 'b', 'c', 'd'].map(id => g.chat({ id })));
  const ms = Date.now() - t0;
  assert.ok(ms < 700 && ms >= 380, `took ${ms} ms`);
  assert.deepEqual(g.snapshot().lanes.map(l => l.calls), [2, 2]);
});

test('a failing lane hands its call to the other lane and rests after maxFails', async () => {
  const bad = async () => { throw new Error('ring timeout'); };
  const logs = [];
  const g = new GpuLanes([bad, lane(5)], { maxFails: 2, restMs: 60e3, log: m => logs.push(m) });
  const rs = await Promise.all(['a', 'b', 'c'].map(id => g.chat({ id })));
  assert.deepEqual(rs.map(r => r.ok), ['a', 'b', 'c']);
  assert.equal(g.snapshot().lanes[0].resting, true);
  assert.ok(logs.some(l => /rests/.test(l)));
});

test('single lane: an error reaches the caller; a hung call times out', async () => {
  const g = new GpuLanes([async () => { throw new Error('down'); }]);
  await assert.rejects(g.chat({ id: 'x' }), /down/);
  const h = new GpuLanes([() => new Promise(() => {})], { callMs: 50 });
  const keep = setInterval(() => {}, 20); // the monitor's timers keep its loop alive; the call timer itself is unref'd
  try { await assert.rejects(h.chat({ id: 'y' }), /timeout 50 ms/); } finally { clearInterval(keep); }
});

test('onStart gets the queue wait once, onWait fires at enqueue', async () => {
  const g = new GpuLanes([lane(30)]);
  let waits = 0; const started = [];
  await Promise.all([0, 1].map(i => g.chat({ id: i }, 1, () => waits++, w => started.push(w))));
  assert.equal(waits, 2);
  assert.equal(started.length, 2);
  assert.ok(started[1] >= 25);
});

test('cloud overflow: a prio-1 request waiting longer than afterMs goes to the cloud, within budget; prio 0/2 never', async () => {
  let t = 0; const local = [], cloud = [];
  const g = new GpuLanes([lane(10, local)], { now: () => t });
  let budget = 1;
  g.setOverflow({ chat: async req => { cloud.push(req.id); return { ok: 'cloud-' + req.id }; }, afterMs: 1000, prio: 1, allow: () => budget-- > 0, everyMs: 1e9 });
  clearInterval(g.overflow.timer);
  const busy = g.chat({ id: 'running' }, 1);          // takes the lane
  const a = g.chat({ id: 'a' }, 1), b = g.chat({ id: 'b' }, 1), n = g.chat({ id: 'new' }, 0), s = g.chat({ id: 'static' }, 2);
  assert.equal(g.spill(), 0, 'nothing has waited long enough');
  t = 2000;
  assert.equal(g.spill(), 1, 'one request, budget 1');
  assert.deepEqual(await a, { ok: 'cloud-a' });
  assert.deepEqual(cloud, ['a']);
  await Promise.all([busy, b, n, s]);
  assert.deepEqual(local, ['running', 'new', 'b', 'static']);
  assert.equal(g.snapshot().cloud.calls, 1);
});

test('cloud overflow: a failed cloud call goes back to the local queue and is not sent to the cloud again', async () => {
  let t = 0; const local = [];
  const g = new GpuLanes([lane(5, local)], { now: () => t, log: () => {} });
  let tries = 0;
  g.setOverflow({ chat: async () => { tries++; throw new Error('forge 503'); }, afterMs: 100, prio: 1, everyMs: 1e9 });
  clearInterval(g.overflow.timer);
  const busy = g.chat({ id: 'running' }, 1), a = g.chat({ id: 'a' }, 1);
  t = 500; g.spill(); await sleep(1); g.spill();
  assert.deepEqual(await a, { ok: 'a' });
  await busy;
  assert.equal(tries, 1); assert.equal(g.snapshot().cloud.errors, 1);
});

test('cloud overflow per priority: new packages (prio 0) spill after their own shorter wait, HF/static (2) never', async () => {
  let t = 0; const local = [], cloud = [];
  const g = new GpuLanes([lane(10, local)], { now: () => t });
  g.setOverflow({ chat: async req => { cloud.push(req.id); return { ok: 'cloud-' + req.id }; }, afterByPrio: { 0: 180e3, 1: 600e3 }, everyMs: 1e9 });
  clearInterval(g.overflow.timer);
  const busy = g.chat({ id: 'running' }, 1);
  const n = g.chat({ id: 'new' }, 0), u = g.chat({ id: 'upd' }, 1), s = g.chat({ id: 'static' }, 2);
  t = 200e3;
  assert.equal(g.spill(), 1, 'only the new package has waited long enough');
  assert.deepEqual(await n, { ok: 'cloud-new' });
  t = 700e3;
  assert.equal(g.spill(), 1, 'now the update too');
  await Promise.all([busy, u, s]);
  assert.deepEqual(cloud, ['new', 'upd']);
  assert.deepEqual(local, ['running', 'static']);
  assert.deepEqual(g.snapshot().cloud.byPrio, { 0: 1, 1: 1 });
});
