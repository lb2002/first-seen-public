// Our past mistakes as a regression test: every live flag since 16 Dec 2026 (239), with the facts and verdicts recorded
// at the time (refreshed with the current engine where the release can still be downloaded) and labelled by what we
// later learned. Built by scripts/replay-live.mjs. A change to the gate must keep every confirmed find and must not
// publish a false positive that was retracted.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { ledgerWorthy } from '../../src/engine/verdict/gate.js';

const { rows } = JSON.parse(fs.readFileSync(new URL('../regression-live.json', import.meta.url), 'utf8'));
const now = new Date('2026-12-18T00:00:00Z');
const key = r => `${r.ecosystem}:${r.name}@${r.version}`;
// Known false positives the gate still publishes (none: Alerro03/convnext-breakhis rescanned after PR #161).
const KNOWN_FP = new Set();

test('replay: every confirmed live find is still published', () => {
  const tp = rows.filter(r => r.label === 'tp');
  assert.ok(tp.length >= 19);
  const lost = tp.filter(r => !ledgerWorthy(r, { now })).map(key);
  assert.deepEqual(lost, []);
});

test('replay: no retracted false positive is published again', () => {
  const fp = rows.filter(r => r.label === 'fp');
  assert.ok(fp.length >= 200);
  const published = fp.filter(r => ledgerWorthy(r, { now })).map(key).filter(k => !KNOWN_FP.has(k));
  assert.deepEqual(published, []);
});
