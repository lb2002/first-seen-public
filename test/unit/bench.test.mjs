import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { classify, osvTime, osvImport, scannedIndex, runBench } from '../../monitor/bench.mjs';

test('bench classifies each OSV malware version by what the monitor did', () => {
  const osvAt = '2026-12-17T20:00:00Z';
  assert.equal(classify({ flag: { at: '2026-12-17T19:00:00Z' }, osvAt }), 'flagged_before');
  assert.equal(classify({ flag: { at: '2026-12-17T21:00:00Z' }, osvAt }), 'flagged_after');
  assert.equal(classify({ flag: { at: '2026-12-17T19:00:00Z', retracted: { at: 'x' } }, osvAt }), 'retracted');
  assert.equal(classify({ row: { d: 'pass' }, osvAt }), 'passed');
  assert.equal(classify({ row: { d: 'warn' }, osvAt }), 'passed');
  assert.equal(classify({ row: { d: 'removed' }, osvAt }), 'removed');
  assert.equal(classify({ row: { d: 'dropped' }, osvAt }), 'dropped');
  assert.equal(classify({ osvAt }), 'not_seen');
});

test('OSV time = earliest of published and origin detection (backdating), public = first import', () => {
  const v = { published: '2026-12-17T20:06:15Z', database_specific: { 'malicious-packages-origins': [{ modified_time: '2026-12-17T18:30:42Z', import_time: '2026-12-18T00:26:00Z' }, { modified_time: '2026-12-17T20:00:00Z', import_time: '2026-12-17T20:37:00Z' }] } };
  assert.equal(osvTime(v), '2026-12-17T18:30:42.000Z');
  assert.equal(osvImport(v), '2026-12-17T20:37:00.000Z');
});

test('scanned index keeps a real decision over skip/dropped rows; runBench end to end with a stub OSV', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'bench-'));
  writeFileSync(join(dir, 'scanned-2026-12-17.jsonl'), [
    { k: 'npm:evil@1.0.0', d: 'dropped', at: '2026-12-17T10:00:00Z' },
    { k: 'npm:evil@1.0.0', d: 'pass', ts: 2, rl: ['network_call'], at: '2026-12-17T10:01:00Z' },
    { k: 'npm:gone@1.0.0', d: 'removed', at: '2026-12-17T10:02:00Z' },
  ].map(r => JSON.stringify(r)).join('\n') + '\n');
  assert.equal(scannedIndex(dir, ['2026-12-17']).idx.get('npm:evil@1.0.0').d, 'pass');
  const adv = (id, name, ver, pub) => ({ id, published: pub, affected: [{ package: { ecosystem: 'npm', name }, versions: [ver] }] });
  const docs = { 'MAL-1': adv('MAL-1', 'evil', '1.0.0', '2026-12-17T12:00:00Z'), 'MAL-2': adv('MAL-2', 'gone', '1.0.0', '2026-12-17T12:00:00Z'), 'MAL-3': adv('MAL-3', 'caught', '2.0.0', '2026-12-17T12:00:00Z'), 'MAL-4': adv('MAL-4', 'unseen', '0.1.0', '2026-12-17T12:00:00Z') };
  const fetchFn = async url => {
    if (url.endsWith('npm/modified_id.csv')) return new Response(Object.keys(docs).map(id => `2026-12-17T12:00:00Z,${id}`).join('\n') + '\n2026-01-01T00:00:00Z,MAL-0\n');
    if (url.includes('/modified_id.csv')) return new Response('');
    const id = url.match(/(MAL-\d+)\.json$/)[1]; return new Response(JSON.stringify(docs[id]));
  };
  const flags = { a: { eco: 'npm', name: 'caught', version: '2.0.0', at: '2026-12-17T11:30:00Z', confirmed: { ids: ['MAL-3'] } }, b: { eco: 'npm', name: 'fp', version: '1.0.0', at: '2026-12-17T11:00:00Z', retracted: { at: 'x' } } };
  const b = await runBench({ dataDir: dir, flags, now: new Date('2026-12-18T07:00:00Z'), fetchFn, log: () => {} });
  assert.deepEqual([b.outcome.flagged_before, b.outcome.passed, b.outcome.removed_before_fetch, b.outcome.not_seen], [1, 1, 1, 1]);
  assert.equal(b.recallSeen, 50);
  assert.equal(b.leadMinutes.vsOsvMedian, 30);
  assert.deepEqual([b.ledger.confirmed, b.ledger.retracted, b.ledger.open, b.ledger.precisionDecided], [1, 1, 0, 50]);
});

// Per-version OSV times (19 Dec): bip39-utils MAL-2026-22037 covered 1.0.0 first; 1.0.1 came in with a later origin.
test('osvTime/osvImport use the origins that list the version', async () => {
  const { osvTime, osvImport } = await import('../../monitor/bench.mjs');
  const v = { published: '2026-12-18T13:45:36Z', database_specific: { 'malicious-packages-origins': [
    { import_time: '2026-12-18T14:11:41.278Z', modified_time: '2026-12-18T13:45:36Z', source: 'amazon-inspector', versions: ['1.0.0'] },
    { import_time: '2026-12-18T15:37:12.822Z', modified_time: '2026-12-18T15:25:53.162Z', source: 'kam193', versions: ['1.0.0', '1.0.1'] },
    { import_time: '2026-12-18T16:12:33.781Z', modified_time: '2026-12-18T16:02:36Z', source: 'amazon-inspector', versions: ['1.0.1'] },
  ] } };
  assert.equal(osvImport(v, '1.0.0'), '2026-12-18T14:11:41.278Z');
  assert.equal(osvImport(v, '1.0.1'), '2026-12-18T15:37:12.822Z');
  assert.equal(osvTime(v, '1.0.0'), '2026-12-18T13:45:36.000Z');
  assert.equal(osvTime(v, '1.0.1'), '2026-12-18T15:25:53.162Z');
  assert.equal(osvTime(v), '2026-12-18T13:45:36.000Z');
  assert.equal(osvImport(v), '2026-12-18T14:11:41.278Z');
  // origins without a versions list still count for every version
  const old = { published: '2026-12-16T19:01:02Z', database_specific: { 'malicious-packages-origins': [{ import_time: '2026-12-16T20:36:21Z', modified_time: '2026-12-16T19:01:02Z' }] } };
  assert.equal(osvImport(old, '0.0.1'), '2026-12-16T20:36:21.000Z');
});
