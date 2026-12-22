// OpenTimestamps without dependencies: parse, serialize, stamp on several calendars, upgrade, verify against Bitcoin.
// File format: https://github.com/opentimestamps/python-opentimestamps (core/timestamp.py, core/op.py, core/notary.py).
// The same file runs in the monitor and, copied as-is, in the public ledger's verify.mjs, so a judge checks our proofs
// with code that never talks to us: only to OpenTimestamps calendars (upgrade) and two independent block explorers.
import { createHash } from 'node:crypto';

export const MAGIC = Buffer.concat([Buffer.from('\x00OpenTimestamps\x00\x00Proof\x00', 'latin1'), Buffer.from([0xbf, 0x89, 0xe2, 0xe8, 0x84, 0xe8, 0x92, 0x94])]);
export const CALENDARS = [
  'https://alice.btc.calendar.opentimestamps.org',
  'https://bob.btc.calendar.opentimestamps.org',
  'https://finney.calendar.eternitywall.com',
  'https://btc.calendar.catallaxy.com',
];
export const EXPLORERS = ['https://mempool.space/api', 'https://blockstream.info/api'];
const TAG = { pending: '83dfe30d2ef90c8e', bitcoin: '0588960d73d71901', litecoin: '06869a0d73d71b45', ethereum: '30fe8087b5c7ead7' };
const UA = { 'User-Agent': 'first-seen-ledger (+https://github.com/lb2002/first-seen-ledger)' };
const hash = (alg, x) => createHash(alg).update(x).digest();

// ---------- bytes ----------
class Reader {
  constructor(b, i = 0) { this.b = b; this.i = i; }
  byte() { if (this.i >= this.b.length) throw new Error('truncated proof'); return this.b[this.i++]; }
  bytes(n) { if (this.i + n > this.b.length) throw new Error('truncated proof'); const s = this.b.subarray(this.i, this.i + n); this.i += n; return s; }
  varuint() { let v = 0, shift = 0; for (;;) { const x = this.byte(); v += (x & 0x7f) * 2 ** shift; if (!(x & 0x80)) return v; shift += 7; if (shift > 63) throw new Error('varuint too long'); } }
  varbytes(max = 8192) { const n = this.varuint(); if (n > max) throw new Error('varbytes too long'); return this.bytes(n); }
}
const varuint = v => { const out = []; do { let x = v % 128; v = Math.floor(v / 128); if (v) x |= 0x80; out.push(x); } while (v); return Buffer.from(out); };
const varbytes = b => Buffer.concat([varuint(b.length), b]);

// ---------- ops ----------
const UNARY = { 0x08: 'sha256', 0x02: 'sha1', 0x03: 'ripemd160', 0xf2: 'reverse', 0xf3: 'hexlify' };
const BINARY = { 0xf0: 'append', 0xf1: 'prepend' };
function applyOp(op, msg) {
  switch (op.name) {
    case 'sha256': case 'sha1': case 'ripemd160': return hash(op.name, msg);
    case 'reverse': return Buffer.from(msg).reverse();
    case 'hexlify': return Buffer.from(msg.toString('hex'), 'latin1');
    case 'append': return Buffer.concat([msg, op.arg]);
    case 'prepend': return Buffer.concat([op.arg, msg]);
  }
  throw new Error('unsupported op ' + op.name);
}
const opCode = name => Number(Object.entries({ ...UNARY, ...BINARY }).find(([, n]) => n === name)[0]);

// ---------- timestamp tree: { msg, attestations: [{type, height?, uri?, tag?, payload}], ops: [{op, ts}] } ----------
function parseTimestamp(r, msg, depth = 0) {
  if (depth > 256) throw new Error('proof too deep');
  const ts = { msg, attestations: [], ops: [] };
  const item = tag => {
    if (tag === 0x00) {
      const t = r.bytes(8).toString('hex'), payload = r.varbytes();
      const a = { tag: t, payload };
      const p = new Reader(payload);
      if (t === TAG.pending) { a.type = 'pending'; a.uri = p.varbytes(1000).toString('latin1'); }
      else if (t === TAG.bitcoin) { a.type = 'bitcoin'; a.height = p.varuint(); }
      else a.type = Object.keys(TAG).find(k => TAG[k] === t) || 'unknown';
      ts.attestations.push(a);
    } else {
      const name = UNARY[tag] || BINARY[tag];
      if (!name) throw new Error(`unknown op 0x${tag.toString(16)}`);
      const op = { name, arg: BINARY[tag] ? r.varbytes(4096) : undefined };
      const next = applyOp(op, msg);
      ts.ops.push({ op, ts: parseTimestamp(r, next, depth + 1) });
    }
  };
  let tag = r.byte();
  while (tag === 0xff) { item(r.byte()); tag = r.byte(); }
  item(tag);
  return ts;
}
function serializeTimestamp(ts) {
  const items = [
    ...ts.attestations.map(a => Buffer.concat([Buffer.from([0]), Buffer.from(a.tag, 'hex'), varbytes(a.payload)])),
    ...ts.ops.map(({ op, ts: child }) => Buffer.concat([Buffer.from([opCode(op.name)]), op.arg ? varbytes(op.arg) : Buffer.alloc(0), serializeTimestamp(child)])),
  ];
  if (!items.length) throw new Error('empty timestamp');
  return Buffer.concat(items.map((b, i) => (i < items.length - 1 ? Buffer.concat([Buffer.from([0xff]), b]) : b)));
}

/** Parse a detached .ots file: { fileHashOp, digest, ts }. */
export function parse(buf) {
  if (!buf.subarray(0, MAGIC.length).equals(MAGIC)) throw new Error('not an OpenTimestamps proof');
  const r = new Reader(buf, MAGIC.length);
  if (r.varuint() !== 1) throw new Error('unsupported proof version');
  const fileHashOp = UNARY[r.byte()];
  const len = { sha256: 32, sha1: 20, ripemd160: 20 }[fileHashOp];
  if (!len) throw new Error('unsupported file hash');
  const digest = Buffer.from(r.bytes(len));
  const ts = parseTimestamp(r, digest);
  if (r.i !== buf.length) throw new Error('trailing bytes in proof');
  return { fileHashOp, digest, ts };
}
export const serialize = ({ fileHashOp = 'sha256', digest, ts }) => Buffer.concat([MAGIC, varuint(1), Buffer.from([opCode(fileHashOp)]), digest, serializeTimestamp(ts)]);

/** Every attestation with the message it attests and the path length, e.g. for listing calendars and block heights. */
export function attestations(ts, out = []) {
  for (const a of ts.attestations) out.push({ ...a, msg: ts.msg });
  for (const { ts: c } of ts.ops) attestations(c, out);
  return out;
}

/** Merge timestamp b (same msg) into a: union of attestations and op branches. */
function merge(a, b) {
  if (!a.msg.equals(b.msg)) throw new Error('merge of different messages');
  for (const x of b.attestations) if (!a.attestations.some(y => y.tag === x.tag && y.payload.equals(x.payload))) a.attestations.push(x);
  for (const x of b.ops) {
    const same = a.ops.find(y => y.op.name === x.op.name && (!x.op.arg || (y.op.arg && y.op.arg.equals(x.op.arg))));
    if (same) merge(same.ts, x.ts); else a.ops.push(x);
  }
  return a;
}

// ---------- calendars ----------
/**
 * Stamp a file digest on several calendars (OpenTimestamps style: one proof that forks to every calendar that answered).
 * Returns { proof, calendars: [uri...], errors: [...] }; throws if fewer than `min` calendars answered.
 */
export async function stamp(data, { calendars = CALENDARS, min = 2, fetchImpl = fetch, timeout = 15000 } = {}) {
  const digest = hash('sha256', data);
  const ts = { msg: digest, attestations: [], ops: [] };
  const ok = [], errors = [];
  await Promise.all(calendars.map(async url => {
    try {
      const r = await fetchImpl(`${url}/digest`, { method: 'POST', body: digest, headers: { ...UA, Accept: 'application/vnd.opentimestamps.v1' }, signal: AbortSignal.timeout(timeout) });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const sub = parseTimestamp(new Reader(Buffer.from(await r.arrayBuffer())), digest);
      merge(ts, sub); ok.push(url);
    } catch (e) { errors.push(`${url}: ${e.message}`); }
  }));
  if (ok.length < min) throw Object.assign(new Error(`only ${ok.length} of ${calendars.length} calendars answered: ${errors.join('; ')}`), { partial: ok.length ? serialize({ digest, ts }) : null, calendars: ok });
  return { proof: serialize({ digest, ts }), calendars: ok.sort(), errors };
}

/**
 * Resubmit the batch digest of an existing proof to calendars it does not name yet, and merge their pending
 * attestations into it. Nothing already in the proof is changed or removed: the new branches only add later
 * commitments next to the old ones, so the earliest attestation still wins at verification.
 * Returns { proof (new buffer, or null if no calendar was added), added: [uri...], errors }.
 */
export async function extend(buf, data, { calendars = CALENDARS, fetchImpl = fetch, timeout = 15000 } = {}) {
  const p = parse(buf);
  if (p.fileHashOp !== 'sha256' || !hash('sha256', data).equals(p.digest)) throw new Error('proof is for a different file');
  const have = new Set(attestations(p.ts).filter(a => a.type === 'pending').map(a => a.uri));
  const added = [], errors = [];
  for (const url of calendars.filter(c => !have.has(c))) {
    try {
      const r = await fetchImpl(`${url}/digest`, { method: 'POST', body: p.digest, headers: { ...UA, Accept: 'application/vnd.opentimestamps.v1' }, signal: AbortSignal.timeout(timeout) });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      merge(p.ts, parseTimestamp(new Reader(Buffer.from(await r.arrayBuffer())), p.digest)); added.push(url);
    } catch (e) { errors.push(`${url}: ${e.message}`); }
  }
  return { proof: added.length ? serialize(p) : null, added, errors };
}

/**
 * Ask each pending calendar for its Bitcoin path and graft the answer next to the pending attestation.
 * Returns { proof (new buffer or null if unchanged), bitcoin: n, pending: n, errors }.
 */
export async function upgrade(buf, { fetchImpl = fetch, timeout = 20000, allow = CALENDARS } = {}) {
  const p = parse(buf);
  let changed = false; const errors = [];
  const walk = async ts => {
    for (const a of ts.attestations.filter(x => x.type === 'pending')) {
      if (!allow.includes(a.uri)) { errors.push(`skip unknown calendar ${a.uri}`); continue; }
      try {
        const r = await fetchImpl(`${a.uri}/timestamp/${ts.msg.toString('hex')}`, { headers: { ...UA, Accept: 'application/vnd.opentimestamps.v1' }, signal: AbortSignal.timeout(timeout) });
        if (r.status === 404) continue;
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        const sub = parseTimestamp(new Reader(Buffer.from(await r.arrayBuffer())), ts.msg);
        if (!attestations(sub).some(x => x.type === 'bitcoin')) continue;
        merge(ts, sub); changed = true;
      } catch (e) { errors.push(`${a.uri}: ${e.message}`); }
    }
    for (const { ts: c } of ts.ops) await walk(c);
  };
  await walk(p.ts);
  const all = attestations(p.ts);
  return { proof: changed ? serialize(p) : null, bitcoin: all.filter(a => a.type === 'bitcoin').length, pending: all.filter(a => a.type === 'pending').length, errors };
}

// ---------- verification against Bitcoin ----------
async function blockFrom(api, height, fetchImpl, timeout) {
  const h = await fetchImpl(`${api}/block-height/${height}`, { headers: UA, signal: AbortSignal.timeout(timeout) });
  if (!h.ok) throw new Error(`${api} height HTTP ${h.status}`);
  const id = (await h.text()).trim();
  const b = await fetchImpl(`${api}/block/${id}`, { headers: UA, signal: AbortSignal.timeout(timeout) });
  if (!b.ok) throw new Error(`${api} block HTTP ${b.status}`);
  const j = await b.json();
  return { api, hash: id, merkleRoot: j.merkle_root, time: j.timestamp };
}

/**
 * Verify a proof for `data`: the file digest matches, and each Bitcoin attestation's message equals the merkle root
 * of that block as reported by EVERY reachable explorer (at least `minExplorers`). Returns the earliest verified block.
 */
export async function verify(buf, data, { explorers = EXPLORERS, minExplorers = 2, fetchImpl = fetch, timeout = 20000 } = {}) {
  const p = parse(buf);
  if (data && !hash(p.fileHashOp, data).equals(p.digest)) return { ok: false, reason: 'file does not match the proof digest' };
  const all = attestations(p.ts);
  const btc = all.filter(a => a.type === 'bitcoin');
  const pending = [...new Set(all.filter(a => a.type === 'pending').map(a => a.uri))];
  if (!btc.length) return { ok: false, reason: 'no Bitcoin attestation yet (calendar pending)', pending };
  const results = [];
  for (const a of btc.sort((x, y) => x.height - y.height)) {
    const root = Buffer.from(a.msg).reverse().toString('hex'); // explorers show the merkle root byte-reversed
    const seen = [], errors = [];
    for (const api of explorers) {
      for (let k = 1; k <= 2; k++) { try { seen.push(await blockFrom(api, a.height, fetchImpl, timeout)); break; } catch (e) { if (k === 2) errors.push(e.message); } }
    }
    const agree = seen.filter(s => s.merkleRoot === root), disagree = seen.filter(s => s.merkleRoot !== root);
    const res = { height: a.height, merkleRoot: root, explorers: seen.map(s => ({ api: s.api, match: s.merkleRoot === root, hash: s.hash })), errors, time: agree[0] && new Date(agree[0].time * 1000).toISOString(), blockHash: agree[0]?.hash };
    // Any disagreement fails the check. If an explorer is down, one agreeing explorer still confirms, flagged as partial.
    res.ok = agree.length > 0 && disagree.length === 0;
    res.partial = res.ok && agree.length < Math.min(minExplorers, explorers.length);
    results.push(res);
    if (disagree.length) return { ok: false, reason: `${disagree.map(d => new URL(d.api).host).join(', ')} reported a different merkle root for block ${a.height}: proof NOT confirmed`, results, pending };
    if (res.ok) return { ok: true, partial: res.partial, height: a.height, time: res.time, blockHash: res.blockHash, merkleRoot: root, explorers: res.explorers, errors, results, pending };
  }
  return { ok: false, reason: `block explorers unreachable (${results[0]?.errors[0] || 'network'}), try again later`, results, pending };
}
