// 22 Dec queue bug (health findings #17, #23): reproduced away from the live model server, with stub lanes and stub threads.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { GpuLanes } from '../../monitor/gpu-lanes.mjs';
import { ScanPool } from '../../monitor/scan-pool.mjs';
import { cloudBudget } from '../../monitor/cloud-budget.mjs';

const sleep = ms => new Promise(r => setTimeout(r, ms));
const stub = new URL('../stubs/scan-worker-stub.mjs', import.meta.url);

// ---------- fault 1: a job that ends leaves its model request queued ----------
test('a queued model request is removed when its job ends; the lane never runs it', async () => {
  const ran = []; let release; const hold = new Promise(r => { release = r; });
  const g = new GpuLanes([async req => { ran.push(req.id); if (req.id === 'busy') await hold; return { ok: req.id }; }]);
  const busy = g.chat({ id: 'busy' }, 0);
  const ac = new AbortController();
  const dead = g.chat({ id: 'dead' }, 1, null, null, ac.signal);
  const live = g.chat({ id: 'live' }, 1);
  assert.equal(g.snapshot().queued, 2);
  ac.abort();
  await assert.rejects(dead, /cancelled/);
  assert.equal(g.snapshot().queued, 1, 'only the live request is left');
  release();
  await Promise.all([busy, live]);
  assert.deepEqual(ran, ['busy', 'live']);
  assert.equal(g.snapshot().cancelled, 1);
  await assert.rejects(g.chat({ id: 'late' }, 1, null, null, ac.signal), /cancelled/, 'a request after the end is refused');
  assert.deepEqual(ran, ['busy', 'live']);
});

test('a request already running is not cancelled', async () => {
  const g = new GpuLanes([async req => { await sleep(30); return { ok: req.id }; }]);
  const ac = new AbortController();
  const p = g.chat({ id: 'a' }, 1, null, null, ac.signal);
  await sleep(5); ac.abort();
  assert.deepEqual(await p, { ok: 'a' });
});

test('thread retirement while the job waits for the model: the job fails and its request leaves the queue', async () => {
  // the monitor aborts the job's signal when the job ends (finally); here the same wiring around ScanPool + GpuLanes
  const ran = []; let release; const hold = new Promise(r => { release = r; });
  const g = new GpuLanes([async req => { ran.push(req.q ?? req.id); if (req.id === 'busy') await hold; return 'ok'; }]);
  const busy = g.chat({ id: 'busy' }, 0); // the GPU is taken for longer than the drain limit
  const pool = new ScanPool({ threads: 1, maxJobs: 1, drainMs: 100, maxDrainMs: 300, script: stub });
  try {
    const ac = new AbortController();
    const job = pool.scan({ name: 'w' }, {}, req => g.chat(req, 1, null, null, ac.signal)).finally(() => ac.abort());
    await pool.scan({ name: 'q' }); // thread replaced while 'w' waits for the model
    await assert.rejects(job, /scan thread retired/);
    assert.equal(pool.stats.drainKilled, 1);
    await sleep(10);
    assert.equal(g.snapshot().queued, 0, 'no dead request left in the model queue');
    release(); await busy; await sleep(10);
    assert.deepEqual(ran, ['busy'], 'the model never ran the dead request');
  } finally { await pool.close(); }
});

// ---------- fault 2: cloud budget counted after the call; burst at midnight UTC ----------
function waiting(g, n, prio = 1) { const ps = []; for (let i = 0; i < n; i++) ps.push(g.chat({ id: 'j' + i }, prio).catch(() => null)); return ps; }

test('reproduction of the old wiring: counting inside the call lets every waiting job through at once', () => {
  let t = Date.parse('2026-12-22T00:00:05Z');
  const g = new GpuLanes([() => new Promise(() => {})], { now: () => t }); // the GPU stays busy
  const rec = { day: '2026-12-21', n: 200 };
  const b = cloudBudget(rec, 200, () => t);
  g.setOverflow({ afterMs: 1000, prio: 1, everyMs: 1e9, maxInFlight: Infinity, allow: () => b.used().n < 200, chat: async () => { b.used().n++; return 'x'; } });
  clearInterval(g.overflow.timer);
  waiting(g, 996); t += 20 * 60e3;
  assert.equal(g.spill(), 995, 'old behaviour: 995 calls in one tick (22 Dec 00:00Z)');
});

test('midnight UTC: the new day allows at most CLOUD_PER_DAY calls in all and CLOUD_CONCURRENCY at once', async () => {
  let t = Date.parse('2026-12-21T23:40:00Z'); // jobs queued 20 min before midnight
  const g = new GpuLanes([() => new Promise(() => {})], { now: () => t });
  const rec = { day: '2026-12-21', n: 200 }; // yesterday's budget used up
  const b = cloudBudget(rec, 200, () => t);
  let inCloud = 0, maxInCloud = 0, sent = 0;
  g.setOverflow({ afterMs: 600e3, prio: 1, everyMs: 1e9, maxInFlight: 4, allow: () => b.take(),
    chat: async () => { sent++; inCloud++; maxInCloud = Math.max(maxInCloud, inCloud); await sleep(1); inCloud--; return 'cloud'; } });
  clearInterval(g.overflow.timer);
  waiting(g, 996);
  t = Date.parse('2026-12-21T23:59:59Z');
  assert.equal(g.spill(), 0, 'old day: budget used up');
  t = Date.parse('2026-12-22T00:00:01Z');
  assert.equal(g.spill(), 4, 'new day: only CLOUD_CONCURRENCY at once');
  assert.equal(rec.day, '2026-12-22'); assert.equal(rec.n, 4, 'counted before the calls went out');
  for (let i = 0; i < 200; i++) { await sleep(2); g.spill(); }
  assert.equal(sent, 200, 'never more than CLOUD_PER_DAY on the new day');
  assert.equal(rec.n, 200);
  assert.ok(maxInCloud <= 4, `in flight ${maxInCloud}`);
  assert.equal(g.spill(), 0);
});

test('a cloud call that fails for a job that has ended is not put back in the local queue', async () => {
  let t = 0;
  const g = new GpuLanes([() => new Promise(() => {})], { now: () => t, log: () => {} });
  let fail; const failing = new Promise((_, rej) => { fail = rej; });
  g.setOverflow({ afterMs: 10, prio: 1, everyMs: 1e9, allow: () => true, chat: () => failing });
  clearInterval(g.overflow.timer);
  g.chat({ id: 'busy' }, 0).catch(() => null);
  const ac = new AbortController();
  const p = g.chat({ id: 'x' }, 1, null, null, ac.signal);
  t = 100; assert.equal(g.spill(), 1);
  ac.abort(); fail(new Error('fetch failed'));
  await assert.rejects(p, /cancelled/);
  assert.equal(g.snapshot().queued, 0);
});
