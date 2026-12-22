import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, existsSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Sealed, CHECK_AFTER_H } from '../../monitor/sealed.mjs';
import { verify } from '../../monitor/ledger.mjs';

test('sealed records: seal, stamp in a batch, survive a restart, reveal only on confirmation', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sealed-'));
  const s = new Sealed(dir);
  const at = new Date(Date.now() - 2 * 3600e3).toISOString();
  const d = s.seal('npm', 'evil-pkg', '1.0.0', 'suspicious', ['judge'], at);
  assert.ok(d);
  assert.equal(s.seal('npm', 'evil-pkg', '1.0.0', 'suspicious', [], at), null, 'one record per release');
  assert.deepEqual(s.due(), [], 'not checked before it is stamped');
  const stamped = [];
  const b = await s.flush(async p => { stamped.push(p); return true; });
  assert.equal(b.n, 1); assert.equal(stamped.length, 1);
  assert.ok(readFileSync(join(dir, b.rel), 'utf8').includes(d), 'digest is in the batch file');
  assert.match(b.rel, /commitments\/\d{4}-\d\d-\d\d\/sealed-\d{6}\.txt$/);
  // restart: state comes back from disk
  const s2 = new Sealed(dir);
  const due = s2.due();
  assert.equal(due.length, 1, '1 h check is due');
  s2.checked(due[0]);
  assert.equal(s2.due().length, 0, 'next check only after 6 h');
  assert.equal(new Sealed(dir).entries.get(d).checks, 1, 'checks persist');
  assert.equal(CHECK_AFTER_H[1], 6);
  // nothing revealed yet
  assert.ok(!existsSync(join(dir, 'revealed-sealed')));
  const row = s2.confirm(s2.entries.get(d), { ids: ['MAL-2026-1'], published: '2026-12-18T12:00:00Z' });
  assert.ok(verify(row.salt, row.line, d), 'revealed salt + line recompute the digest');
  assert.equal(JSON.parse(row.line).verdict, 'watch:suspicious', 'the line itself says it was a held-back record');
  assert.ok(readdirSync(join(dir, 'revealed-sealed'))[0].endsWith('.jsonl'), 'revealed in its own directory, never revealed/');
  assert.ok(!existsSync(join(dir, 'revealed')));
  const feed = new Sealed(dir).feedRows();
  assert.equal(feed.length, 1); assert.equal(feed[0].kind, 'sealed'); assert.equal(feed[0].batch, b.rel);
  assert.equal(new Sealed(dir).due().length, 0, 'confirmed records are not checked again');
});

test('sealed records: a seal written before a crash goes into the next batch', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sealed-'));
  const s = new Sealed(dir);
  s.seal('pypi', 'x', '0.1', 'malicious', ['theft']);
  const s2 = new Sealed(dir);
  assert.equal(s2.pending.length, 1);
  const b = await s2.flush(async () => true);
  assert.equal(b.n, 1);
  assert.equal(new Sealed(dir).pending.length, 0);
});
