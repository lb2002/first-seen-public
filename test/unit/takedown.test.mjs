import { test } from 'node:test';
import assert from 'node:assert/strict';
import { takenDown } from '../../src/engine/registry/npm.js';

test('npm takedown: real takedowns yes, old name-squat holders and staged-publishing placeholders no', () => {
  // tslib: 0.0.1-security from 2016, real releases since (false block on 17 Dec)
  assert.equal(takenDown({ 'dist-tags': { latest: '2.9.1' }, versions: { '0.0.1-security': {}, '2.9.1': {} }, time: { '0.0.1-security': '2016-06-16T22:56:19Z', '2.9.1': '2026-10-30T20:20:28Z' } }, '2.9.1'), false);
  // @atlaskit/flag-client: staged publishing placeholder next to real releases
  assert.equal(takenDown({ 'dist-tags': { latest: '1.2.2' }, versions: { '0.0.0-stage': {}, '1.2.2': {} }, time: {} }, '1.2.2'), false);
  // malware replaced by npm
  assert.equal(takenDown({ 'dist-tags': { latest: '0.0.1-security' }, versions: { '0.0.1-security': {} }, time: {} }, '1.0.0'), true);
  // holder added after this version (old version entries stay listed)
  assert.equal(takenDown({ 'dist-tags': { latest: '1.0.1' }, versions: { '1.0.0': {}, '0.0.1-security': {} }, time: { '1.0.0': '2026-12-01T00:00:00Z', '0.0.1-security': '2026-12-02T00:00:00Z' } }, '1.0.0'), true);
  // only a stage placeholder left
  assert.equal(takenDown({ 'dist-tags': {}, versions: { '0.0.0-stage': {} }, time: {} }, '1.0.0'), true);
});

test('an exact version the registry does not have is a warning, not a silent check of latest', async () => {
  const { scanPackage } = await import('../../src/engine/scan.js');
  const r = await scanPackage({ ecosystem: 'npm', name: 'x' }, { prefetched: { name: 'x', 'dist-tags': { latest: '1.0.0' }, versions: { '1.0.0': { version: '1.0.0' } }, time: {} }, skipOsv: true });
  assert.equal(r.version, '1.0.0');
  const miss = await scanPackage({ ecosystem: 'npm', name: 'x', version: '9.9.9' }, { prefetched: { name: 'x', 'dist-tags': { latest: '1.0.0' }, versions: { '1.0.0': { version: '1.0.0' } }, time: {} }, skipOsv: true });
  assert.equal(miss.decision, 'warn'); assert.match(miss.headline, /9\.9\.9 is not on the npm registry.*latest is 1\.0\.0/); assert.deepEqual(miss.missingVersion, { asked: '9.9.9', latest: '1.0.0' });
});

test('any 0.0.N-security is a security holder (crossenv, babelcli use 0.0.2-security)', async () => {
  const { takenDown, isHolder } = await import('../../src/engine/registry/npm.js');
  assert.ok(isHolder('0.0.2-security') && isHolder('0.0.1-security') && !isHolder('1.0.0-security-fix'));
  const crossenv = { 'dist-tags': { latest: '0.0.2-security' }, versions: { '0.0.1-security': {}, '1.0.0': {}, '1.0.1': {}, '0.0.2-security': {} }, time: { '0.0.1-security': '2017-08-01T00:00:00Z', '1.0.0': '2017-07-19T00:00:00Z', '1.0.1': '2017-07-20T00:00:00Z', '0.0.2-security': '2018-01-01T00:00:00Z' } };
  assert.equal(takenDown(crossenv, '0.0.2-security'), true);
  assert.equal(takenDown(crossenv, '1.0.1'), true);
  // a name held in 2016 and re-published later is fine; held again later -> the release before the new holder is the removed one
  const again = { 'dist-tags': { latest: '3.0.0' }, versions: { '0.0.1-security': {}, '2.0.0': {}, '0.0.2-security': {}, '3.0.0': {} }, time: { '0.0.1-security': '2016-01-01T00:00:00Z', '2.0.0': '2020-01-01T00:00:00Z', '0.0.2-security': '2024-01-01T00:00:00Z', '3.0.0': '2025-01-01T00:00:00Z' } };
  assert.equal(takenDown(again, '2.0.0'), true);
  assert.equal(takenDown(again, '3.0.0'), false);
});
