import { test } from 'node:test';
import assert from 'node:assert/strict';
import { feedLookup, feedId, networkDecision, stricter } from '../../src/engine/index.js';

test('open network flags warn, revealed or publicly reported ones block (17 Dec: 4 of 22 open flags were real)', () => {
  const feed = { flags: [{ id: feedId('npm', 'open-pkg', '1.0.0'), at: 'x' }, { id: feedId('pypi', 'Rep_Pkg', '1.0.0'), at: 'x', reported: 'https://github.com/ossf/malicious-packages/pull/1' }],
    revealed: [{ ecosystem: 'npm', name: 'conf-pkg', version: '2.0.0', osv_ids: ['MAL-1'] }] };
  assert.equal(networkDecision(feedLookup(feed, 'npm', 'open-pkg', '1.0.0')), 'warn');
  assert.equal(networkDecision(feedLookup(feed, 'pypi', 'rep-pkg', '1.0.0')), 'block');
  assert.equal(networkDecision(feedLookup(feed, 'npm', 'conf-pkg', '2.0.0')), 'block');
  assert.equal(networkDecision(feedLookup(feed, 'npm', 'other', '1.0.0')), null);
  assert.equal(stricter('pass', 'warn'), 'warn');
  assert.equal(stricter('block', 'warn'), 'block');
  assert.equal(stricter('warn', null), 'warn');
  assert.equal(stricter('error', 'warn'), 'warn');
});
