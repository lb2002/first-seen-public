import test from 'node:test';
import assert from 'node:assert/strict';
import { retryDelay, NEW_DELAYS } from '../../monitor/retry-policy.mjs';

test('new package (textmint 1.0.0 case) gets three spaced retries, then gives up', () => {
  const job = { eco: 'pypi', name: 'textmint', version: '1.0.0', prio: 0 };
  assert.equal(retryDelay(job), 60e3);
  assert.equal(retryDelay({ ...job, retries: 1 }), 5 * 60e3);
  assert.equal(retryDelay({ ...job, retries: 2 }), 20 * 60e3);
  assert.equal(retryDelay({ ...job, retries: 3 }), null);
  assert.ok(NEW_DELAYS.reduce((a, b) => a + b) > 20 * 60e3, 'spans more than a 20-minute mirror blip');
});

test('hot release counts as new', () => {
  assert.equal(retryDelay({ prio: 1, hot: true, retries: 1 }), 5 * 60e3);
});

test('updates keep the single 60 s retry', () => {
  assert.equal(retryDelay({ prio: 1 }), 60e3);
  assert.equal(retryDelay({ prio: 1, retries: 1 }), null);
  assert.equal(retryDelay({ prio: 2, hardOnly: true, retries: 1 }), null);
});

test('update with a tarball 404 (npm CDN not there yet) gets a second try after 5 min', () => {
  const why = 'archive could not be read: HTTP 404 for https://registry.npmjs.org/a/-/a-1.0.1.tgz';
  assert.equal(retryDelay({ prio: 1 }, why), 60e3);
  assert.equal(retryDelay({ prio: 1, retries: 1 }, why), 5 * 60e3);
  assert.equal(retryDelay({ prio: 1, retries: 2 }, why), null);
  assert.equal(retryDelay({ prio: 2, hardOnly: true, retries: 1 }, why), 5 * 60e3, 'static lane too');
  assert.equal(retryDelay({ prio: 1, retries: 1 }, 'timeout after 60000 ms'), null, 'other errors keep one retry');
});
