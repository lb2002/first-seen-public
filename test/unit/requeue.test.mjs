import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseKey, addRequeue, takeRequeue } from '../../monitor/requeue.mjs';

test('parseKey reads scoped and plain names, rejects junk', () => {
  assert.deepEqual(parseKey('npm:supunfernando-vip-baileys@0.0.11'), { eco: 'npm', name: 'supunfernando-vip-baileys', version: '0.0.11' });
  assert.deepEqual(parseKey('npm:@jetavie404/why@0.0.3'), { eco: 'npm', name: '@jetavie404/why', version: '0.0.3' });
  assert.deepEqual(parseKey('pypi:pyhrev200@0.0.1'), { eco: 'pypi', name: 'pyhrev200', version: '0.0.1' });
  for (const bad of ['npm:left-pad', 'gem:x@1', 'npm:@scope@1.0.0', '', 'npm:x@1 2']) assert.equal(parseKey(bad), null, bad);
});

test('requests are taken once, deduplicated, and the file is gone after', () => {
  const p = join(mkdtempSync(join(tmpdir(), 'rq-')), 'requeue.jsonl');
  assert.deepEqual(takeRequeue(p), []);
  addRequeue(p, 'npm:@jetavie404/why@0.0.3', 'gate fix #226');
  addRequeue(p, 'npm:@jetavie404/why@0.0.3');
  addRequeue(p, 'npm:supunfernando-vip-baileys@0.0.11');
  assert.throws(() => addRequeue(p, 'npm:no-version'));
  const got = takeRequeue(p);
  assert.deepEqual(got.map(r => `${r.name}@${r.version}`), ['@jetavie404/why@0.0.3', 'supunfernando-vip-baileys@0.0.11']);
  assert.equal(got[0].why, 'gate fix #226');
  assert.equal(existsSync(p), false);
  assert.deepEqual(takeRequeue(p), []);
});
