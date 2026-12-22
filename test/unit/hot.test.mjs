import { test } from 'node:test';
import assert from 'node:assert/strict';
import { npmHijackShape, pypiHijackShape, BenignMemory } from '../../monitor/hot.mjs';
import { versionInfo } from '../../src/engine/registry/npm.js';
import { versionInfo as pypiInfo } from '../../src/engine/registry/pypi.js';

const pack = (prev, cur) => ({ name: 'lib', time: { created: '2024-01-01T00:00:00Z', '1.0.0': '2024-01-01T00:00:00Z', '1.0.1': '2026-12-18T00:00:00Z' },
  versions: { '1.0.0': { name: 'lib', version: '1.0.0', maintainers: [{ name: 'alice' }], _npmUser: { name: 'alice' }, ...prev }, '1.0.1': { name: 'lib', version: '1.0.1', maintainers: [{ name: 'alice' }], _npmUser: { name: 'alice' }, ...cur } } });
const hot = p => npmHijackShape(p, versionInfo(p, '1.0.1'));

test('npm: clean update is not hot', () => { assert.equal(hot(pack({}, {})), null); });
test('npm: install hook added', () => { assert.deepEqual(hot(pack({}, { scripts: { postinstall: 'node x.js' } })), ['install hook added']); });
test('npm: provenance dropped', () => {
  assert.deepEqual(hot(pack({ dist: { attestations: { url: 'u' } } }, { dist: {} })), ['provenance dropped']);
  assert.equal(hot(pack({ dist: { attestations: { url: 'u' } } }, { dist: { attestations: { url: 'v' } } })), null);
});
test('npm: publisher who was not a maintainer; trusted publishing is not', () => {
  assert.match(hot(pack({}, { _npmUser: { name: 'mallory' } }))[0], /mallory/);
  assert.equal(hot(pack({}, { _npmUser: { name: 'GitHub Actions', email: 'npm-oidc-no-reply@github.com', trustedPublisher: { id: 'github' } } })), null);
});
test('npm: first release has nothing to compare', () => {
  const p = pack({}, {}); delete p.versions['1.0.0']; delete p.time['1.0.0'];
  assert.equal(npmHijackShape(p, versionInfo(p, '1.0.1')), null);
});
test('pypi: wheels before, source-only now', () => {
  const f = (t, d) => ({ packagetype: t, upload_time_iso_8601: d, filename: t === 'sdist' ? 'x.tar.gz' : 'x.whl', url: 'u' });
  const all = { info: { name: 'lib', version: '2.0' }, releases: { '1.0': [f('bdist_wheel', '2024-01-01T00:00:00Z'), f('sdist', '2024-01-01T00:00:00Z')], '2.0': [f('sdist', '2026-12-18T00:00:00Z')] } };
  assert.match(pypiHijackShape(all, pypiInfo(all, '2.0'))[0], /wheel dropped/);
  all.releases['2.0'].push(f('bdist_wheel', '2026-12-18T00:00:00Z'));
  assert.equal(pypiHijackShape(all, pypiInfo(all, '2.0')), null);
});
test('benign memory: only judged benign passes are kept; warn/hot forget; reused keeps', () => {
  const m = new BenignMemory({ ttlMs: 1000 });
  m.note('npm', 'a', '1.0.0', { judged: true, decision: 'pass', verdict: { verdict: 'benign' }, triageScore: 5, ruleIds: ['net'] }, 0);
  assert.deepEqual(m.get('npm', 'a', 10), { version: '1.0.0', ts: 5, rules: ['net'], at: new Date(0).toISOString() });
  m.note('npm', 'a', '1.0.1', { judged: false, decision: 'pass', judgeReused: '1.0.0' }, 20);
  assert.equal(m.get('npm', 'a', 30).version, '1.0.0');
  m.note('npm', 'a', '1.0.2', { judged: true, decision: 'warn', verdict: { verdict: 'suspicious' } }, 40);
  assert.equal(m.get('npm', 'a', 50), null);
  m.note('npm', 'b', '1', { judged: true, decision: 'pass', verdict: { verdict: 'benign' }, hot: true }, 0);
  assert.equal(m.get('npm', 'b', 1), null);
  m.note('npm', 'c', '1', { judged: true, decision: 'pass', verdict: { verdict: 'benign' } }, 0);
  assert.equal(m.get('npm', 'c', 2000), null, 'expired');
});
