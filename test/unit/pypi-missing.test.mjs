import test from 'node:test';
import assert from 'node:assert/strict';
import { onPypiMissing, notDue, MISSING_WINDOW_MS } from '../../monitor/pypi-missing.mjs';

test('PyPI 404 for an announced release: retried with backoff for the whole window, then gone (19 Dec: pdf-to-boxes live after ~4 min)', () => {
  const t0 = Date.parse('2026-12-19T08:50:40Z');
  let retry = {}, prev, t = t0, steps = 0;
  for (;;) {
    retry = {};
    const r = onPypiMissing(retry, 'pdf-to-boxes', ['0.1.0'], prev, t);
    if (r === 'gone') break;
    prev = retry['pdf-to-boxes'];
    assert.equal(prev.firstAt, t0);
    assert.ok(notDue(prev, t), 'parked right after a 404');
    assert.ok(!notDue(prev, prev.nextAt), 'due at nextAt');
    t = prev.nextAt; steps++;
  }
  assert.ok(t - t0 >= MISSING_WINDOW_MS, 'not written off before the window ends');
  assert.ok(steps >= 5 && steps <= 10, `retries ${steps}`);
  assert.ok(prev.nextAt - prev.firstAt > 4 * 60e3, 'still retried ~4 min after the first 404');
});

test('azlin (MAL-2026-22067, removed): still ends as a gone row, not retried forever', () => {
  const retry = {};
  const old = { versions: ['0.1.0'], tries: 9, missing: true, firstAt: 0, nextAt: 1 };
  assert.equal(onPypiMissing(retry, 'azlin', ['0.1.0'], old, MISSING_WINDOW_MS + 1), 'gone');
  assert.equal(retry.azlin, undefined);
});

test('ordinary fetch-error retries (no missing flag) are never parked', () => {
  assert.equal(notDue({ versions: ['1'], tries: 1 }, 0), false);
});
