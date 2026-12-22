import test from 'node:test';
import assert from 'node:assert/strict';
import { errReason } from '../../monitor/err-reason.mjs';

test('groups the messages seen on the box', () => {
  assert.match(errReason('archive could not be read: HTTP 404 for https://registry.npmjs.org/x/-/x-1.tgz'), /^http_404: /);
  assert.match(errReason('archive could not be read: timeout after 60000 ms'), /^timeout: /);
  assert.match(errReason('archive could not be read: HTTP 401'), /^http_denied: /);
  assert.match(errReason('terminated'), /^connection_reset: /);
  assert.match(errReason('fetch failed'), /^network: /);
  assert.match(errReason('weird thing'), /^other: weird thing/);
});

test('never empty', () => {
  assert.equal(errReason(undefined), 'unknown');
  assert.equal(errReason(''), 'unknown');
  assert.ok(errReason('x'.repeat(500)).length < 120);
});
