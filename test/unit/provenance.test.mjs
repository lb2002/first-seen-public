import test from 'node:test';
import assert from 'node:assert/strict';
import { cheapSignals, releaseTimes } from '../../src/engine/triage/provenance.js';

const iso = d => new Date(d).toISOString();
function packument(entries) {
  const versions = {}, time = { created: iso(entries[0].at) };
  for (const e of entries) { versions[e.v] = { version: e.v, _npmUser: { name: e.by }, dist: e.att ? { attestations: { url: 'x' } } : {}, repository: e.repo }; time[e.v] = iso(e.at); }
  return { name: 'lib', versions, time };
}
const info = (p, v) => ({ name: 'lib', version: v, createdAt: new Date(p.time.created), publishedAt: new Date(p.time[v]) });
const ids = s => s.map(x => x.id).sort();

test('provenance dropped and first-time publisher on a hijack-shaped release', () => {
  const rel = [...Array(6)].map((_, i) => ({ v: `1.0.${i}`, at: `2025-0${i + 1}-01`, by: 'owner', att: true, repo: 'github:owner/lib' }));
  rel.push({ v: '1.0.6', at: '2025-07-02', by: 'stranger', att: false, repo: 'github:owner/lib' });
  const p = packument(rel);
  assert.deepEqual(ids(cheapSignals('npm', p, info(p, '1.0.6'), new Date('2025-07-03'))), ['first_time_publisher', 'provenance_dropped']);
});

test('first release via npm trusted publishing (OIDC) is not a first-time publisher', () => {
  const rel = [...Array(6)].map((_, i) => ({ v: `2.4.${i}`, at: `2025-0${i + 1}-01`, by: 'maint', repo: 'github:owner/lib' }));
  rel.push({ v: '2.5.0', at: '2025-07-02', by: 'GitHub Actions', repo: 'github:owner/lib' });
  const p = packument(rel);
  p.versions['2.5.0']._npmUser = { name: 'GitHub Actions', email: 'npm-oidc-no-reply@github.com', trustedPublisher: { id: 'github' } };
  assert.deepEqual(ids(cheapSignals('npm', p, info(p, '2.5.0'), new Date('2025-07-03'))), []);
  delete p.versions['2.5.0']._npmUser.trustedPublisher; p.versions['2.5.0']._npmUser.email = 'x@example.com';
  assert.deepEqual(ids(cheapSignals('npm', p, info(p, '2.5.0'), new Date('2025-07-03'))), ['first_time_publisher']);
  // a look-alike address chosen by an attacker must not count as trusted publishing
  p.versions['2.5.0']._npmUser.email = 'npm-oidc@evil.tld';
  assert.deepEqual(ids(cheapSignals('npm', p, info(p, '2.5.0'), new Date('2025-07-03'))), ['first_time_publisher']);
});

test('dormant release after a year; quiet maintainer release with provenance kept is only dormant', () => {
  const p = packument([{ v: '1.0.0', at: '2020-01-01', by: 'a', att: true }, { v: '1.1.0', at: '2020-02-01', by: 'a', att: true }, { v: '1.2.0', at: '2022-06-01', by: 'a', att: true }]);
  assert.deepEqual(ids(cheapSignals('npm', p, info(p, '1.2.0'), new Date('2022-06-02'))), ['dormant_release']);
});

test('burst of versions on a brand-new package; none for a steady project', () => {
  const p = packument([...Array(6)].map((_, i) => ({ v: `0.0.${i + 1}`, at: `2026-12-16T1${i}:00:00Z`, by: 'x' })));
  assert.deepEqual(ids(cheapSignals('npm', p, info(p, '0.0.6'), new Date('2026-12-16T16:00:00Z'))), ['release_burst']);
  const q = packument([...Array(6)].map((_, i) => ({ v: `1.${i}.0`, at: `2024-0${i + 1}-01`, by: 'x' })));
  assert.deepEqual(cheapSignals('npm', q, info(q, '1.5.0'), new Date('2024-06-02')), []);
});

test('PyPI release times come from the earliest file upload', () => {
  const doc = { releases: { '1.0': [{ upload_time_iso_8601: '2024-01-02T00:00:00Z' }, { upload_time_iso_8601: '2024-01-01T00:00:00Z' }], '0.9': [{ upload_time_iso_8601: '2023-01-01T00:00:00Z' }] } };
  assert.deepEqual(releaseTimes('pypi', doc).map(([v, t]) => [v, t.toISOString().slice(0, 10)]), [['0.9', '2023-01-01'], ['1.0', '2024-01-01']]);
});
