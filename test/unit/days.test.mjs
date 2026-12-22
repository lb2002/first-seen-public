import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { rebuildDays } from '../../monitor/days.mjs';

test('stats.days is rebuilt from the scanned log after a restart', () => {
  const dir = mkdtempSync(join(tmpdir(), 'fs-days-'));
  const rows = [{ k: 'npm:a@1', d: 'pass', j: false }, { k: 'pypi:b@1', d: 'block', j: true }, { k: 'npm:c@1', d: 'skip' }, { k: 'npm:d@1', d: 'removed', j: false }];
  writeFileSync(join(dir, 'scanned-2026-12-17.jsonl'), rows.map(r => JSON.stringify(r)).join('\n') + '\nnot json\n');
  const days = { '2026-12-17': { eco: { npm: 1 }, lat: [5, 7], judged: 0, n: 1 } };
  rebuildDays(days, dir, new Date('2026-12-17T20:00:00Z'));
  assert.deepEqual(days['2026-12-17'], { eco: { npm: 2, pypi: 1 }, lat: [5, 7], judged: 1, n: 3 });
  const big = { '2026-12-17': { eco: { npm: 99 }, lat: [], judged: 9, n: 99 } };
  rebuildDays(big, dir, new Date('2026-12-17T20:00:00Z'));
  assert.equal(big['2026-12-17'].n, 99, 'never lowers a live counter');
});
