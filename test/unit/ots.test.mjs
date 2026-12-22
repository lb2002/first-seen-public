import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { otsUpgrade, hasBitcoinAttestation } from '../../monitor/ledger.mjs';

const HEADER = Buffer.concat([Buffer.from('\x00OpenTimestamps\x00\x00Proof\x00', 'latin1'), Buffer.from([0xbf, 0x89, 0xe2, 0xe8, 0x84, 0xe8, 0x92, 0x94, 0x01, 0x08])]);
const vb = b => Buffer.concat([Buffer.from([b.length]), b]);
const uri = 'https://alice.btc.calendar.opentimestamps.org';

test('otsUpgrade replays the ops to the calendar commitment and splices in the Bitcoin attestation', async () => {
  const digest = createHash('sha256').update('batch\n').digest();
  const nonce = Buffer.from('00112233445566778899aabbccddeeff', 'hex'), time = Buffer.from([1, 2, 3, 4]), tail = Buffer.alloc(8, 7);
  const pending = Buffer.concat([Buffer.from([0x00]), Buffer.from('83dfe30d2ef90c8e', 'hex'), vb(vb(Buffer.from(uri)))]);
  const ops = Buffer.concat([Buffer.from([0xf0]), vb(nonce), Buffer.from([0x08, 0xf1]), vb(time), Buffer.from([0xf0]), vb(tail)]);
  const proof = Buffer.concat([HEADER, digest, ops, pending]);
  const expect = Buffer.concat([time, createHash('sha256').update(Buffer.concat([digest, nonce])).digest(), tail]).toString('hex');
  const btc = Buffer.concat([Buffer.from([0x08, 0x00]), Buffer.from('0588960d73d71901', 'hex'), vb(Buffer.from([0x90, 0xd1, 0x37]))]);
  let asked = null;
  const up = await otsUpgrade(proof, async u => { asked = u; return { status: 200, ok: true, arrayBuffer: async () => btc }; });
  assert.equal(asked, `${uri}/timestamp/${expect}`);
  assert.ok(hasBitcoinAttestation(up));
  assert.ok(up.subarray(0, HEADER.length + 32 + ops.length).equals(proof.subarray(0, HEADER.length + 32 + ops.length)), 'path to the commitment unchanged');
  assert.equal(await otsUpgrade(proof, async () => ({ status: 404, ok: false })), null, 'still pending');
  assert.equal(await otsUpgrade(up, async () => { throw new Error('no call'); }), null, 'already upgraded');
});

// ---- multi-calendar stamp, forked upgrade, verification against two explorers (monitor/ots.mjs) ----
import * as ots from '../../monitor/ots.mjs';
const PENDING = '83dfe30d2ef90c8e', BITCOIN = '0588960d73d71901';
const att = (tag, payload) => Buffer.concat([Buffer.from([0x00]), Buffer.from(tag, 'hex'), vb(payload)]);
const sha = x => createHash('sha256').update(x).digest();
const res = (buf, status = 200) => ({ status, ok: status < 400, arrayBuffer: async () => buf, text: async () => buf.toString(), json: async () => JSON.parse(buf.toString()) });

function fakeNet({ down = [], height = 870000 } = {}) {
  const roots = {}; // calendar commitment hex -> merkle root (internal byte order)
  return { roots, fetch: async (url, opts = {}) => {
    const u = new URL(url), cal = u.origin;
    if (down.includes(cal)) throw new Error('fetch failed');
    if (u.pathname === '/digest') { // calendar: append nonce, sha256, pending at itself
      const nonce = sha(Buffer.from(cal)).subarray(0, 8);
      return res(Buffer.concat([Buffer.from([0xf0]), vb(nonce), Buffer.from([0x08]), att(PENDING, vb(Buffer.from(cal)))]));
    }
    if (u.pathname.startsWith('/timestamp/')) { // calendar: prepend sibling, sha256, Bitcoin attestation
      const msg = Buffer.from(u.pathname.slice(11), 'hex'), sib = Buffer.alloc(32, 9);
      roots[cal] = sha(Buffer.concat([sib, msg]));
      return res(Buffer.concat([Buffer.from([0xf1]), vb(sib), Buffer.from([0x08]), att(BITCOIN, Buffer.from([height & 0x7f | 0x80, (height >> 7) & 0x7f | 0x80, height >> 14]))]));
    }
    const m = u.pathname.match(/\/api\/block-height\/(\d+)$/); if (m) return res(Buffer.from('00000000blockhash'));
    if (u.pathname.endsWith('/block/00000000blockhash')) {
      const root = Object.values(roots)[0];
      return res(Buffer.from(JSON.stringify({ merkle_root: Buffer.from(root).reverse().toString('hex'), timestamp: 1765990000 })));
    }
    return res(Buffer.from('nope'), 404);
  } };
}

test('stamp forks to every calendar that answers and needs at least 2', async () => {
  const net = fakeNet({ down: ['https://alice.btc.calendar.opentimestamps.org'] });
  const s = await ots.stamp(Buffer.from('batch\n'), { fetchImpl: net.fetch });
  assert.equal(s.calendars.length, 3);
  const p = ots.parse(s.proof);
  assert.ok(p.digest.equals(sha(Buffer.from('batch\n'))));
  assert.deepEqual(ots.attestations(p.ts).map(a => a.uri).sort(), s.calendars);
  assert.ok(ots.serialize(p).equals(s.proof), 'round trip');
  const few = fakeNet({ down: ots.CALENDARS.slice(1) });
  await assert.rejects(ots.stamp(Buffer.from('x'), { fetchImpl: few.fetch }), e => e.partial && e.calendars.length === 1);
});

test('upgrade grafts Bitcoin paths into a forked proof; verify needs both explorers to agree on the merkle root', async () => {
  const net = fakeNet();
  const data = Buffer.from('batch\n');
  const { proof } = await ots.stamp(data, { fetchImpl: net.fetch, calendars: ots.CALENDARS.slice(0, 2) });
  assert.deepEqual(await ots.verify(proof, data, { fetchImpl: net.fetch }).then(v => [v.ok, v.pending.length]), [false, 2]);
  const u = await ots.upgrade(proof, { fetchImpl: net.fetch });
  assert.ok(u.proof && u.bitcoin === 2);
  const v = await ots.verify(u.proof, data, { fetchImpl: net.fetch });
  assert.equal(v.ok, true); assert.equal(v.height, 870000); assert.equal(v.explorers.length, 2);
  assert.equal((await ots.verify(u.proof, Buffer.from('other'), { fetchImpl: net.fetch })).ok, false, 'wrong file');
  // an explorer that disagrees makes the check fail
  const liar = async (url, o) => url.includes('blockstream') && url.includes('/block/0') ? res(Buffer.from(JSON.stringify({ merkle_root: 'ab'.repeat(32), timestamp: 1 }))) : net.fetch(url, o);
  assert.equal((await ots.verify(u.proof, data, { fetchImpl: liar })).ok, false);
});

import * as tsa from '../../monitor/tsa.mjs';
test('RFC 3161: request is DER for sha256(data); a failed TSA is retried and errors name the cause', async () => {
  const { digest, der } = tsa.request(Buffer.from('batch\n'), Buffer.from('0102030405060708', 'hex'));
  assert.equal(der[0], 0x30); assert.ok(der.includes(digest)); assert.equal(der.length, der[1] + 2);
  let calls = 0;
  const flaky = async () => { calls++; throw Object.assign(new Error('fetch failed'), { cause: { code: 'ETIMEDOUT' } }); };
  const r = await tsa.timestamp(Buffer.from('x'), { tsas: { a: 'http://a' }, fetchImpl: flaky, tries: 2 });
  assert.equal(calls, 2); assert.deepEqual(Object.keys(r.tokens), []); assert.match(r.errors[0], /ETIMEDOUT/);
});

test('extend resubmits a stale pending proof to the missing calendars and keeps every old attestation byte', async () => {
  const net = fakeNet();
  const data = Buffer.from('batch 054324\n');
  const [finney, catallaxy] = [ots.CALENDARS[2], ots.CALENDARS[3]];
  const { proof } = await ots.stamp(data, { fetchImpl: net.fetch, calendars: [finney, catallaxy] });
  const before = ots.attestations(ots.parse(proof).ts).map(a => a.uri + ':' + a.msg.toString('hex')).sort();
  // alice is down: bob is added, alice is reported and retried next pass
  const x = await ots.extend(proof, data, { fetchImpl: fakeNet({ down: [ots.CALENDARS[0]] }).fetch });
  assert.deepEqual(x.added, [ots.CALENDARS[1]]);
  assert.equal(x.errors.length, 1);
  const after = ots.attestations(ots.parse(x.proof).ts).map(a => a.uri + ':' + a.msg.toString('hex')).sort();
  for (const b of before) assert.ok(after.includes(b), 'old attestation kept: ' + b);
  assert.equal(after.length, 3);
  // the merged proof still verifies end to end once upgraded
  const u = await ots.upgrade(x.proof, { fetchImpl: net.fetch });
  assert.equal((await ots.verify(u.proof, data, { fetchImpl: net.fetch })).ok, true);
  // nothing missing -> null; wrong file -> refused
  const full = await ots.stamp(data, { fetchImpl: net.fetch });
  assert.equal((await ots.extend(full.proof, data, { fetchImpl: net.fetch })).proof, null);
  await assert.rejects(ots.extend(proof, Buffer.from('other'), { fetchImpl: net.fetch }), /different file/);
});
