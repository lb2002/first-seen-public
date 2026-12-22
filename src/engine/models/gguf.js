// Static GGUF analysis (llama.cpp, Ollama, LM Studio): read the header with HTTP range requests, never load the model.
// Two places where a GGUF file has carried an attack (Nov-Dec 2026, Malspark, JFrog XRAY-1204820):
//  1. tokenizer.chat_template (Jinja) that tells a tool-using agent to download and run a program;
//  2. bytes after the last tensor: a Windows program parked there, unpacked later by an armed template.
// We return the templates as text lines (the content rules judge them) and a line for trailing data.

// ggml type id -> [block size, bytes per block]. Unknown types: tensor sizes, and so the trailing check, are skipped.
const TYPE = {
  0: [1, 4], 1: [1, 2], 2: [32, 18], 3: [32, 20], 6: [32, 22], 7: [32, 24], 8: [32, 34], 9: [32, 36], 10: [256, 84],
  11: [256, 110], 12: [256, 144], 13: [256, 176], 14: [256, 210], 15: [256, 292], 16: [256, 66], 17: [256, 74], 18: [256, 98],
  19: [256, 50], 20: [32, 18], 21: [256, 110], 22: [256, 82], 23: [256, 136], 24: [1, 1], 25: [1, 2], 26: [1, 4], 27: [1, 8],
  28: [1, 8], 29: [256, 56], 30: [1, 2], 34: [256, 54], 35: [256, 66], 39: [32, 17],
};
const CHUNK = 2 * 1024 * 1024;

/** Sequential reader over a remote file: fetches CHUNK-sized ranges on demand, at most maxBytes in all. */
class RangeReader {
  constructor(get, size, maxBytes) { this.get = get; this.size = size; this.max = maxBytes; this.buf = Buffer.alloc(0); this.base = 0; this.pos = 0; this.read = 0; }
  async need(n) {
    while (this.pos + n > this.base + this.buf.length) {
      const from = this.base + this.buf.length;
      if (this.size != null && from >= this.size) throw new Error('truncated gguf');
      if (this.read >= this.max) throw new Error(`header larger than ${this.max} bytes`);
      const to = Math.min(from + Math.max(CHUNK, n) - 1, this.size != null ? this.size - 1 : Infinity);
      const part = await this.get(from, to);
      if (!part?.length) throw new Error('empty range');
      this.read += part.length;
      // keep only what is still ahead of pos: long token arrays must not pile up in memory
      const keep = this.buf.subarray(Math.max(0, this.pos - this.base));
      this.base = Math.max(this.base, this.pos) ; this.buf = Buffer.concat([keep, Buffer.from(part)]);
    }
  }
  async bytes(n) { await this.need(n); const s = this.buf.subarray(this.pos - this.base, this.pos - this.base + n); this.pos += n; return s; }
  async u32() { return (await this.bytes(4)).readUInt32LE(0); }
  async u64() { return Number((await this.bytes(8)).readBigUInt64LE(0)); }
  async str() { const n = await this.u64(); if (n > 64e6) throw new Error('string too long'); return (await this.bytes(n)).toString('utf8'); }
}

const SCALAR = { 0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8 };
async function value(r, type, keepString) {
  if (type === 8) { const s = await r.str(); return keepString ? s : null; }
  if (type === 9) {
    const t = await r.u32(), n = await r.u64();
    if (t === 8) { for (let i = 0; i < n; i++) await r.str(); return null; }
    if (SCALAR[t] == null) throw new Error(`array of type ${t}`);
    await r.bytes(SCALAR[t] * n); return null;
  }
  if (SCALAR[type] == null) throw new Error(`value type ${type}`);
  const b = await r.bytes(SCALAR[type]);
  return type === 4 ? b.readUInt32LE(0) : type === 10 ? Number(b.readBigUInt64LE(0)) : null;
}

/** Parse one GGUF file. get(start, end) returns bytes [start, end]. Returns {templates:{key:text}, trailing, error?}. */
export async function scanGguf(get, size, { maxBytes = 48e6 } = {}) {
  const r = new RangeReader(get, size, maxBytes);
  const out = { templates: {}, trailing: null, tensors: 0 };
  try {
    if ((await r.bytes(4)).toString('latin1') !== 'GGUF') return { ...out, error: 'not a GGUF file' };
    const version = await r.u32();
    if (version < 2) return { ...out, error: `GGUF v${version} not supported` };
    const nTensors = await r.u64(), nKv = await r.u64();
    let align = 32;
    for (let i = 0; i < nKv; i++) {
      const key = await r.str(), type = await r.u32();
      const v = await value(r, type, /chat_template/.test(key));
      if (typeof v === 'string') out.templates[key] = v;
      if (key === 'general.alignment' && typeof v === 'number' && v > 0) align = v;
    }
    let end = 0, known = true;
    for (let i = 0; i < nTensors; i++) {
      await r.str();
      const nd = await r.u32(); let n = 1;
      for (let d = 0; d < nd; d++) n *= await r.u64();
      const t = await r.u32(), off = await r.u64();
      out.tensors++;
      if (!TYPE[t]) { known = false; continue; }
      end = Math.max(end, off + Math.ceil(n / TYPE[t][0]) * TYPE[t][1]);
    }
    const dataStart = Math.ceil(r.pos / align) * align;
    if (known && size != null) {
      const extra = size - (dataStart + end);
      if (extra > 64 * 1024) { // a few bytes of padding are normal; a program is megabytes
        const at = dataStart + end;
        const head = Buffer.from(await get(at, Math.min(at + 4095, size - 1)));
        const s = head.findIndex(b => b !== 0); const lead = s < 0 ? head.subarray(0, 0) : head.subarray(s);
        const kind = lead.subarray(0, 2).toString('latin1') === 'MZ' ? 'Windows executable (MZ)' : lead.subarray(0, 4).toString('latin1') === '\x7fELF' ? 'ELF executable'
          : lead.subarray(0, 2).toString('latin1') === 'PK' ? 'zip archive' : lead.subarray(0, 6).toString('latin1') === '7z\xbc\xaf\x27\x1c' ? '7z archive' : null;
        out.trailing = { offset: at, bytes: extra, kind };
      }
    }
  } catch (e) { out.error = e.message; }
  return out;
}

/** Evidence lines for the bundle: each template verbatim (rules match per line) plus one line for trailing data. */
export function describeGguf(file, res) {
  const lines = [`# gguf metadata of ${file} (static, never loaded; ${res.tensors} tensors)`];
  for (const [k, t] of Object.entries(res.templates)) lines.push(`# ${k}:`, ...t.split('\n'));
  if (res.trailing) lines.push(`${res.trailing.kind ? 'GGUF_EMBEDDED_EXECUTABLE' : 'GGUF_TRAILING_DATA'} ${res.trailing.bytes} bytes after the last tensor at byte ${res.trailing.offset}${res.trailing.kind ? ` (${res.trailing.kind})` : ''}`);
  if (res.error) lines.push(`# parse stopped: ${res.error}`);
  return lines;
}
