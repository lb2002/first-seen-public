// RFC 3161 trusted timestamps, as a second, independent and second-precise proof next to OpenTimestamps.
// Bitcoin gives a trustless upper bound but only to the block (often 1-3 h after the stamp, because calendars batch).
// A signed token from two public timestamp authorities (the kind code-signing uses) pins the batch to the second.
// Check one with OpenSSL: openssl ts -verify -data <batch.txt> -in <batch.txt.digicert.tsr> -CAfile <system CA bundle>
import { createHash, randomBytes } from 'node:crypto';

export const TSAS = { digicert: 'http://timestamp.digicert.com', sectigo: 'http://timestamp.sectigo.com' };
const SHA256_OID = Buffer.from('0609608648016503040201', 'hex');

const der = (tag, body) => {
  const n = body.length, len = n < 128 ? Buffer.from([n]) : n < 256 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 255]);
  return Buffer.concat([Buffer.from([tag]), len, body]);
};

/** DER TimeStampReq for sha256(data) with a random nonce and the TSA certificate requested. */
export function request(data, nonce = randomBytes(8)) {
  const digest = createHash('sha256').update(data).digest();
  const n = nonce[0] & 0x80 ? Buffer.concat([Buffer.from([0]), nonce]) : nonce;
  const imprint = der(0x30, Buffer.concat([der(0x30, Buffer.concat([SHA256_OID, Buffer.from([0x05, 0x00])])), der(0x04, digest)]));
  return { digest, der: der(0x30, Buffer.concat([Buffer.from([0x02, 0x01, 0x01]), imprint, der(0x02, n), Buffer.from([0x01, 0x01, 0xff])])) };
}

/** Lightweight reading of a TimeStampResp: status, genTime (first GeneralizedTime) and whether it carries our digest. */
export function inspect(tsr, digest) {
  if (tsr[0] !== 0x30) throw new Error('not a DER timestamp response');
  // PKIStatusInfo is the first element: SEQUENCE { INTEGER status ... }
  const hdr = tsr[1] & 0x80 ? 2 + (tsr[1] & 0x7f) : 2;
  const statusSeq = tsr.subarray(hdr);
  const status = statusSeq[0] === 0x30 && statusSeq[2] === 0x02 ? statusSeq[4] : -1;
  let genTime = null;
  for (let i = 0; i < tsr.length - 17; i++) {
    if (tsr[i] !== 0x18) continue;
    const len = tsr[i + 1], s = tsr.subarray(i + 2, i + 2 + len).toString('latin1');
    const m = s.match(/^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\.\d+)?Z$/);
    if (m) { genTime = `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}${m[7] || ''}Z`; break; }
  }
  return { status, granted: status === 0 || status === 1, genTime, matches: digest ? tsr.includes(digest) : null };
}

/** Ask each TSA for a token; returns { name: Buffer } for the ones that granted it. */
export async function timestamp(data, { tsas = TSAS, fetchImpl = fetch, timeout = 15000, tries = 3 } = {}) {
  const { digest, der: body } = request(data);
  const out = {}, errors = [];
  await Promise.all(Object.entries(tsas).map(async ([name, url]) => {
    for (let k = 1; k <= tries; k++) try {
      const r = await fetchImpl(url, { method: 'POST', body, headers: { 'Content-Type': 'application/timestamp-query', Accept: 'application/timestamp-reply' }, signal: AbortSignal.timeout(timeout), redirect: 'follow' });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const tsr = Buffer.from(await r.arrayBuffer()), info = inspect(tsr, digest);
      if (!info.granted || !info.matches || !info.genTime) throw new Error(`token rejected (status ${info.status})`);
      out[name] = tsr; return;
    } catch (e) {
      if (k === tries) errors.push(`${name}: ${e.message}${e.cause?.code ? ` (${e.cause.code})` : ''}`);
      else await new Promise(r => setTimeout(r, 2000 * k));
    }
  }));
  return { tokens: out, errors };
}
