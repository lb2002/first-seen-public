// Read single members of a remote zip (PyTorch checkpoints are zips) with HTTP range requests:
// a 5 GB model costs two small downloads, the central directory and the data.pkl member.
import { inflateSync } from 'fflate';

const EOCD = 0x06054b50, EOCD64 = 0x06064b50, LOC64 = 0x07064b50, CEN = 0x02014b50, LOC = 0x04034b50;

/** rangeGet(start, endInclusive) -> Buffer, size -> total bytes. Returns [{name, method, csize, usize, offset}] */
export async function listZip(rangeGet, size) {
  const tailLen = Math.min(size, 65557 + 22);
  const tail = await rangeGet(size - tailLen, size - 1);
  let e = -1;
  for (let k = tail.length - 22; k >= 0; k--) if (tail.readUInt32LE(k) === EOCD) { e = k; break; }
  if (e < 0) throw new Error('not a zip (no end of central directory)');
  let cdSize = tail.readUInt32LE(e + 12), cdOff = tail.readUInt32LE(e + 16), count = tail.readUInt16LE(e + 10);
  if (cdOff === 0xffffffff || count === 0xffff) {
    const l = e - 20;
    if (l < 0 || tail.readUInt32LE(l) !== LOC64) throw new Error('zip64 locator missing');
    const rec64 = Number(tail.readBigUInt64LE(l + 8));
    const r = await rangeGet(rec64, rec64 + 55);
    if (r.readUInt32LE(0) !== EOCD64) throw new Error('zip64 record missing');
    count = Number(r.readBigUInt64LE(32)); cdSize = Number(r.readBigUInt64LE(40)); cdOff = Number(r.readBigUInt64LE(48));
  }
  if (cdSize > 8e6) throw new Error('central directory too large');
  const cd = await rangeGet(cdOff, cdOff + cdSize - 1);
  const out = []; let p = 0;
  for (let n = 0; n < count && p + 46 <= cd.length; n++) {
    if (cd.readUInt32LE(p) !== CEN) break;
    const method = cd.readUInt16LE(p + 10);
    let csize = cd.readUInt32LE(p + 20), usize = cd.readUInt32LE(p + 24);
    const nl = cd.readUInt16LE(p + 28), xl = cd.readUInt16LE(p + 30), cl = cd.readUInt16LE(p + 32);
    let offset = cd.readUInt32LE(p + 42);
    const name = cd.toString('utf8', p + 46, p + 46 + nl);
    let x = p + 46 + nl; const xe = x + xl;
    while (x + 4 <= xe) { // zip64 extra field
      const id = cd.readUInt16LE(x), len = cd.readUInt16LE(x + 2); let q = x + 4;
      if (id === 1) {
        if (usize === 0xffffffff) { usize = Number(cd.readBigUInt64LE(q)); q += 8; }
        if (csize === 0xffffffff) { csize = Number(cd.readBigUInt64LE(q)); q += 8; }
        if (offset === 0xffffffff) { offset = Number(cd.readBigUInt64LE(q)); q += 8; }
      }
      x += 4 + len;
    }
    out.push({ name, method, csize, usize, offset });
    p = xe + cl;
  }
  return out;
}

export async function readMember(rangeGet, entry, maxBytes = 20e6) {
  if (entry.csize > maxBytes) throw new Error(`member ${entry.name} too large (${entry.csize} bytes)`);
  const head = await rangeGet(entry.offset, entry.offset + 29);
  if (head.readUInt32LE(0) !== LOC) throw new Error('bad local header');
  const start = entry.offset + 30 + head.readUInt16LE(26) + head.readUInt16LE(28);
  const data = entry.csize ? await rangeGet(start, start + entry.csize - 1) : Buffer.alloc(0);
  if (entry.method === 0) return data;
  if (entry.method === 8) return Buffer.from(inflateSync(data));
  throw new Error(`unsupported zip method ${entry.method}`);
}
