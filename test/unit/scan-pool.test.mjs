import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ScanPool } from '../../monitor/scan-pool.mjs';
import { parkJob } from '../../monitor/pool.mjs';

const stub = new URL('../stubs/scan-worker-stub.mjs', import.meta.url);

test('scan runs in a thread; model calls come back to the main thread', async () => {
  const pool = new ScanPool({ threads: 2, script: stub });
  try {
    const now = new Date('2026-12-18T15:00:00Z');
    const r = await pool.scan({ name: 'a' }, { now }, async req => `judged ${req.q}`);
    assert.equal(r.answer, 'judged a');
    assert.equal(r.threads, 2);
    assert.equal(r.now, now.toISOString());
    const errored = await pool.scan({ name: 'b' }, {}, async () => { throw new Error('gpu down'); });
    assert.equal(errored.answer, 'ERR:gpu down');
  } finally { await pool.close(); }
});

test('jobs spread over threads and run concurrently in each', async () => {
  const pool = new ScanPool({ threads: 2, script: stub });
  try {
    const t0 = Date.now();
    await Promise.all(Array.from({ length: 8 }, (_, i) => pool.scan({ name: `p${i}`, delay: 300 })));
    assert.ok(Date.now() - t0 < 1500, 'eight 300 ms jobs on two threads finish together');
  } finally { await pool.close(); }
});

test('a thread is replaced after maxJobs scans; in-flight jobs still finish', async () => {
  const pool = new ScanPool({ threads: 1, maxJobs: 3, script: stub });
  try {
    const first = pool.slots[0];
    const rs = [];
    for (let i = 0; i < 7; i++) rs.push(await pool.scan({ name: `r${i}` }));
    assert.notEqual(pool.slots[0], first);
    assert.equal(pool.stats.recycled, 2);
    assert.deepEqual(rs.map(r => r.nth), [1, 2, 3, 1, 2, 3, 1]);
  } finally { await pool.close(); }
});

test('a crashed thread fails its jobs and is respawned', async () => {
  const pool = new ScanPool({ threads: 1, script: stub });
  try {
    await assert.rejects(pool.scan({ name: 'crash' }), /exited/);
    const r = await pool.scan({ name: 'after' });
    assert.equal(r.name, 'after');
    assert.equal(pool.stats.crashed, 1);
  } finally { await pool.close(); }
});

test('the real scan thread loads the engine and answers', async () => {
  const pool = new ScanPool({ threads: 1 });
  try {
    const r = await pool.scan({ ecosystem: 'nosuch', name: 'x', version: '1.0.0' }, { skipOsv: true });
    assert.equal(r.decision, 'error');
    assert.match(r.error, /unsupported ecosystem/);
  } finally { await pool.close(); }
});

test('parkJob frees the worker slot once per job, up to max', () => {
  const pool = { active: 3, parked: 0 };
  const a = {}, b = {};
  assert.equal(parkJob(pool, a, 1), true);
  assert.equal(parkJob(pool, a, 1), false);
  assert.equal(parkJob(pool, b, 1), false);
  assert.deepEqual(pool, { active: 2, parked: 1 });
});

test('a hot mark from the thread reaches the job chat before its model call', async () => {
  const pool = new ScanPool({ threads: 1, script: stub });
  try {
    let hot = false, prioAtCall = null;
    const chat = async () => { prioAtCall = hot ? 0 : 1; return 'x'; };
    chat.markHot = () => { hot = true; };
    await pool.scan({ name: 'hot' }, {}, chat);
    assert.equal(prioAtCall, 0);
  } finally { await pool.close(); }
});

test('a replaced thread with a job that never ends is ended after drainMs, not kept forever', async () => {
  const pool = new ScanPool({ threads: 1, maxJobs: 1, drainMs: 300, script: stub });
  try {
    const old = pool.slots[0];
    const hung = pool.scan({ name: 'hang', delay: 60_000 });
    await pool.scan({ name: 'q' }); // same thread; its 1st finished job starts the replacement while 'hang' is still in it
    assert.notEqual(pool.slots[0], old);
    assert.equal(pool.stats.drainingNow, 1);
    await assert.rejects(hung, /timeout: scan thread retired/);
    assert.equal(pool.stats.drainKilled, 1);
    await new Promise(r => setTimeout(r, 200));
    assert.equal(pool.stats.drainingNow, 0);
    assert.equal(pool.stats.crashed, 0);
  } finally { await pool.close(); }
});

test('a draining thread whose job waits for the model is kept until maxDrainMs', async () => {
  const pool = new ScanPool({ threads: 1, maxJobs: 1, drainMs: 150, maxDrainMs: 900, script: stub });
  try {
    let release; const gate = new Promise(r => { release = r; });
    const waiting = pool.scan({ name: 'w' }, {}, () => gate); // asks the model, answer held back
    await pool.scan({ name: 'q' });                           // replaces the thread while 'w' waits for the model
    await new Promise(r => setTimeout(r, 400));
    assert.equal(pool.stats.drainKilled, 0, 'not ended while its job waits for the GPU queue');
    release('ok');
    assert.equal((await waiting).answer, 'ok');
  } finally { await pool.close(); }
});
