// In-memory view of a package archive. Nothing is ever written to disk or executed.
import { gunzipSync } from 'node:zlib';
import { unzipSync, Gunzip } from 'fflate';

export const MAX_FILE_BYTES = 2_000_000;
export const MAX_TOTAL_BYTES = 40_000_000;
// Code files above MAX_FILE_BYTES are kept clipped to their first CLIP_BYTES: a 2.3 MB obfuscated payload
// (e.g. the @tanstack/vue-router worm file) must not become invisible just because it is big.
export const CLIP_BYTES = 1_000_000;
export const MAX_CODE_BYTES = 32_000_000;
const CLIP_EXT = /\.(c?js|mjs|ts|py|pyw|pth|sh|ps1|rb|rs)$/i;
const TEXT_EXT = /\.(c?js|mjs|ts|tsx|jsx|json|sh|ps1|bat|cmd|py|pyw|pth|cfg|toml|txt|md|yml|yaml|gyp|html|svelte|vue|rb|pl|rs|rake|gemspec|lock|xml|vsixmanifest)$/i;

// The part of a big file that is not kept (the middle of a clipped code file, all of a big data file) is still searched
// for exfiltration endpoints and shell droppers; each match is kept as a small window, a file of its own named
// '<file>~bytes-<offset>.js', so the rules and the judge read it and citations point at it (security review 19 Dec:
// an ngrok POST at byte 1.5M of a 3 MB index.js, or inside a 3 MB lib.dat that index.js requires, scored 0).
export const MIDDLE_RE = /discord(?:app)?\.com\/api\/webhooks|api\.telegram\.org\/bot|webhook\.site|pipedream\.net|requestbin|ngrok\.io|ngrok-free\.app|trycloudflare\.com|oast\.(?:fun|me|pro|live|online|site)|interact\.sh|burpcollaborator|oastify\.com|hooklistener\.com|canarytokens|\b(?:curl|wget)\s[^\n|]{0,200}\|\s*(?:ba|z)?sh\b|https?:\/\/(?!127\.|0\.|10\.|192\.168\.|169\.254\.)\d{1,3}(?:\.\d{1,3}){3}[:/]/gi;
const WINDOW = 1500, MAX_WINDOWS = 4;
// Memory (monitor RSS +75 MiB/min after #275, 19 Dec 14Z): the middle search used to turn a whole big file (up to 32 MB)
// into one string, and zips unpacked every big file, binaries included. Now binaries are never unpacked for it, the search
// reads 1 MB slices, and one package searches at most MIDDLE_BUDGET bytes of big files in total.
const SLICE = 1_000_000, OVERLAP = 4096;
export const MIDDLE_BUDGET = 24_000_000;
export const BINARY_EXT = /\.(so(\.\d+)*|pyd|dll|dylib|a|lib|o|obj|exe|node|wasm|bin|onnx|pt|ckpt|safetensors|gguf|h5|pb|tflite|npy|npz|pkl|whl|jar|zip|gz|tgz|bz2|xz|zst|7z|tar|png|jpe?g|gif|webp|ico|bmp|tiff?|woff2?|ttf|otf|eot|mp[34]|wav|ogg|webm|mov|avi|pdf|sqlite|db|parquet|arrow|mo)$/i;
const textLike = d => { let ctrl = 0; for (const b of d.subarray(0, 512)) if (b < 9 || (b > 13 && b < 32)) ctrl++; return ctrl <= 8; };

export class PackageFiles {
  constructor() { this.files = new Map(); this.sizes = new Map(); this.truncated = false; this.clipped = new Set(); this.tails = new Map(); this.windows = new Set(); this.middleLeft = MIDDLE_BUDGET; }
  add(path, data, size) {
    this.sizes.set(path, size ?? data.length);
    if (data.length <= MAX_FILE_BYTES) this.files.set(path, data);
    // Payloads are often appended at the END of a big bundle (Amazon Q 1.84.0: byte 21.27M of 21.29M), so keep the tail too.
    else if (CLIP_EXT.test(path)) { this.files.set(path, Buffer.from(data.subarray(0, CLIP_BYTES))); this.tails.set(path, Buffer.from(data.subarray(data.length - CLIP_BYTES))); this.clipped.add(path); this.searchMiddle(path, data, CLIP_BYTES, data.length - CLIP_BYTES); }
    else if (data.length <= MAX_CODE_BYTES && !BINARY_EXT.test(path) && textLike(data)) this.searchMiddle(path, data, 0, data.length);
  }
  searchMiddle(path, data, from, to) {
    to = Math.min(to, from + this.middleLeft);
    if (to <= from) return;
    this.middleLeft -= to - from;
    let n = 0, last = -Infinity;
    for (let off = from; off < to && n < MAX_WINDOWS; off += SLICE) {
      const end = Math.min(to, off + SLICE + OVERLAP);
      const text = data.subarray(off, end).toString('latin1');
      MIDDLE_RE.lastIndex = 0;
      for (let m; (m = MIDDLE_RE.exec(text)) && n < MAX_WINDOWS;) {
        const at = off + m.index;
        if (at - last < WINDOW) continue;
        last = at;
        const a = Math.max(from, at - WINDOW), b = Math.min(to, at + WINDOW);
        const name = `${path}~bytes-${a}.js`;
        this.files.set(name, Buffer.from(data.subarray(a, b)));
        this.sizes.set(name, b - a);
        this.windows.add(name);
        n++;
      }
    }
  }
  has(path) { return this.files.has(path); }
  /** Last part of a clipped file as text (null when the file was read whole). */
  tail(path) { const d = this.tails?.get(path); return d ? d.toString('utf8') : null; }
  paths() { return [...this.files.keys()]; }
  text(path) {
    const d = this.files.get(path);
    if (!d) return null;
    if (!TEXT_EXT.test(path) && !/(^|\/)(LICENSE|README|Makefile|setup\.py|PKG-INFO|METADATA|RECORD|entry_points\.txt|Rakefile|Gemfile)$/.test(path)) {
      // binary: only return if it looks like text
      const sample = d.subarray(0, 512);
      let ctrl = 0; for (const b of sample) if (b < 9 || (b > 13 && b < 32)) ctrl++;
      if (ctrl > 8) return null;
    }
    return Buffer.from(d).toString('utf8');
  }
}

function stripRoot(path) {
  // npm tarballs put everything under "package/"; sdists under "<name>-<version>/"
  const i = path.indexOf('/');
  return i >= 0 ? path.slice(i + 1) : path;
}

// Files that decide what runs on install. Kept even after the size budget is spent: npm puts package.json
// wherever it likes in the tarball (cline@2.3.0: after 80 MB of dist/, with "postinstall: npm install -g openclaw").
const MUST_KEEP = /^(?:[^/]+\/)?(?:package\.json|setup\.py|setup\.cfg|pyproject\.toml|PKG-INFO|binding\.gyp|build\.rs|Cargo\.toml|[^/]+\.gemspec|extconf\.rb)$|\.pth$/;
// Never decompress more than this (gzip bombs); a real archive this large is read up to here.
const MAX_STREAM_BYTES = 1_500_000_000;
const LATE_CODE = /\.(c?js|mjs|ts|py|pyw|pth|sh|bash|ps1|bat|cmd|rb|rs|dat|txt|json)$/i;
const LATE_CODE_FILE = 262_144, LATE_CODE_BUDGET = 4_000_000;

/** Minimal ustar/pax reader for .tgz/.tar.gz archives. */
export function readTarGz(buf, { stripFirst = true } = {}) {
  let tar;
  try { tar = gunzipSync(buf, { maxOutputLength: MAX_TOTAL_BYTES * 2 }); }
  catch (e) {
    // Very large archives (next, numpy, cline): stream through the whole archive, keep files until the budget is
    // spent and the install-relevant files wherever they are. The scan says it was partial.
    if (!(e instanceof RangeError) && e?.code !== 'ERR_BUFFER_TOO_LARGE') throw e;
    const sink = tarSink({ stripFirst });
    let got = 0; const STOP = {};
    const g = new Gunzip(chunk => { got += chunk.length; sink.push(Buffer.from(chunk.buffer, chunk.byteOffset, chunk.length)); if (got >= MAX_STREAM_BYTES || sink.done()) throw STOP; });
    // 16 KiB of input per push: gzip expands up to ~1000x, so a 1 MiB push of a bomb became one ~1 GB chunk before the limit was checked.
    try { for (let i = 0; i < buf.length; i += 1 << 14) g.push(buf.subarray(i, i + (1 << 14)), i + (1 << 14) >= buf.length); }
    catch (err) { if (err !== STOP) throw err; }
    const pkg = sink.pkg;
    pkg.truncated = true;
    return pkg;
  }
  return readTar(tar, { stripFirst });
}

/** Decompress only the first `limit` bytes of a gzip stream. */
export function gunzipPrefix(buf, limit) {
  const parts = []; let got = 0; const STOP = {};
  const g = new Gunzip(chunk => { if (got >= limit) return; parts.push(chunk); got += chunk.length; if (got >= limit) throw STOP; });
  try { for (let i = 0; i < buf.length && got < limit; i += 65536) g.push(buf.subarray(i, i + 65536), i + 65536 >= buf.length); }
  catch (e) { if (e !== STOP) throw e; }
  return Buffer.concat(parts.map(p => Buffer.from(p.buffer, p.byteOffset, p.length))).subarray(0, limit);
}

/** Same reader for an uncompressed tar (a .gem is a plain tar holding data.tar.gz and metadata.gz). */
export function readTar(tar, opts = {}) {
  const sink = tarSink(opts);
  sink.push(tar);
  return sink.pkg;
}

/** Incremental tar reader: entries may span chunks. Bodies past the budget are skipped, not buffered. */
function tarSink({ stripFirst = false, keepLarge = false } = {}) {
  const pkg = new PackageFiles();
  let pending = Buffer.alloc(0), total = 0, lateTotal = 0, longName = null, paxPath = null, ended = false;
  let skip = 0;            // body bytes (incl. padding) still to drop
  let want = null;         // { size, padded, keep, path, type } while collecting a body
  const str = (h, a, b) => Buffer.from(h.subarray(a, b)).toString('utf8').replace(/\0.*$/s, '');
  function finishEntry(body) {
    const { type, size } = want;
    if (type === 'L') { longName = body.toString('utf8').replace(/\0.*$/s, ''); return; }
    if (type === 'x') { const m = /\d+ path=([^\n]*)\n/.exec(body.toString('utf8')); paxPath = m ? m[1] : null; return; }
    if (!want.keep) return;
    if (keepLarge) { pkg.sizes.set(want.path, size); pkg.files.set(want.path, body); } else pkg.add(want.path, body, size);
  }
  function step() {
    for (;;) {
      if (ended) { pending = Buffer.alloc(0); return; }
      if (skip) { const n = Math.min(skip, pending.length); skip -= n; pending = pending.subarray(n); if (skip) return; continue; }
      if (want) {
        if (pending.length < want.padded) return;
        const body = Buffer.from(pending.subarray(0, want.size));
        pending = pending.subarray(want.padded);
        finishEntry(body); want = null; continue;
      }
      if (pending.length < 512) return;
      const h = pending.subarray(0, 512);
      if (h.every(b => b === 0)) { ended = true; continue; }
      pending = pending.subarray(512);
      let name = str(h, 0, 100);
      const prefix = str(h, 345, 500);
      if (prefix) name = prefix + '/' + name;
      const size = parseInt(str(h, 124, 136).trim() || '0', 8) || 0;
      const padded = Math.ceil(size / 512) * 512;
      const type = String.fromCharCode(h[156] || 48);
      if (type === 'L' || type === 'x') { want = { size, padded, type, keep: false }; continue; }
      if (type === 'g') { skip = padded; continue; }
      if (longName) { name = longName; longName = null; }
      if (paxPath) { name = paxPath; paxPath = null; }
      if (type !== '0' && type !== '\0' && type !== '7') { skip = padded; continue; }
      // An entry that would land outside the extraction folder ('../../x', '/abs/x'): no build tool makes these; the gem
      // rgsectest22285path 0.1.0 (MAL-2026-22011, 17 Dec) shipped nothing else. Recorded before the root is stripped.
      if (escapesRoot(name) && (pkg.pathEscapes ||= []).length < 10) pkg.pathEscapes.push(name);
      const path = stripFirst ? stripRoot(name) : name;
      total += size;
      const inBudget = total <= MAX_TOTAL_BYTES;
      if (!inBudget) pkg.truncated = true;
      // Past the budget, small code files are still kept (own 4 MB budget): padding an archive with 40 MB of zeros must not
      // hide the 2 KB script an install hook runs (security review 19 Dec).
      const lateCode = !inBudget && size <= LATE_CODE_FILE && (LATE_CODE.test(path) || !/\.[A-Za-z0-9]{1,8}$/.test(path)) && lateTotal + size <= LATE_CODE_BUDGET;
      if (lateCode) lateTotal += size;
      if (inBudget || lateCode || (MUST_KEEP.test(name) && size <= MAX_FILE_BYTES)) want = { size, padded, type, keep: true, path };
      else { pkg.sizes.set(path, size); skip = padded; }
    }
  }
  return {
    pkg,
    push(chunk) { pending = pending.length ? Buffer.concat([pending, chunk]) : chunk; step(); },
    done: () => ended,
  };
}

/** Archive entry path that resolves outside the extraction root: absolute, drive-letter, or a '..' segment. */
export function escapesRoot(name) {
  return /^(?:\/|\\|[A-Za-z]:[\\/])/.test(name) || /(?:^|[\\/])\.\.(?:[\\/]|$)/.test(name);
}

/** Wheels and zip sdists. */
export function readZip(buf, { stripFirst = false } = {}) {
  const pkg = new PackageFiles();
  let total = 0, lateTotal = 0, bigTotal = 0;
  const out = unzipSync(new Uint8Array(buf.buffer, buf.byteOffset, buf.length), { // a view of the download, not a second copy
    filter: f => {
      total += f.originalSize;
      if (total > MAX_TOTAL_BYTES) {
        pkg.truncated = true;
        // Same as tar: 40 MB of zeros in front must not hide a .pth autoloader or a small script (security review 19 Dec).
        const late = f.originalSize <= LATE_CODE_FILE && (MUST_KEEP.test(f.name) || LATE_CODE.test(f.name)) && lateTotal + f.originalSize <= LATE_CODE_BUDGET;
        if (late) lateTotal += f.originalSize;
        return late;
      }
      if (f.originalSize <= MAX_FILE_BYTES) return true;
      // Big files are unpacked only to be clipped (code) or searched (text data), within one budget per package.
      if (f.originalSize > MAX_CODE_BYTES || BINARY_EXT.test(f.name) || (!CLIP_EXT.test(f.name) && bigTotal + f.originalSize > MIDDLE_BUDGET)) return false;
      bigTotal += f.originalSize;
      return true;
    }
  });
  for (const [name, data] of Object.entries(out)) {
    if (name.endsWith('/')) continue;
    if (escapesRoot(name) && (pkg.pathEscapes ||= []).length < 10) pkg.pathEscapes.push(name);
    pkg.add(stripFirst ? stripRoot(name) : name, Buffer.from(data.buffer, data.byteOffset, data.byteLength)); // a view, not a copy
    out[name] = null;
  }
  return pkg;
}

/** RubyGems .gem: unpack data.tar.gz (the gem's files, no root folder) and keep the gemspec as GEM-METADATA.yml. */
export const GEM_METADATA = 'GEM-METADATA.yml';
export function readGem(buf) {
  const outer = readTar(buf, { keepLarge: true });
  const data = outer.files.get('data.tar.gz');
  if (!data) throw new Error('.gem has no data.tar.gz');
  const pkg = readTarGz(data, { stripFirst: false });
  for (const name of outer.paths()) if (escapesRoot(name) && (pkg.pathEscapes ||= []).length < 10) pkg.pathEscapes.push(name);
  const meta = outer.files.get('metadata.gz');
  if (meta) {
    try {
      const yml = gunzipSync(meta, { maxOutputLength: MAX_FILE_BYTES });
      pkg.add(GEM_METADATA, Buffer.from(yml));
      pkg.gemExtensions = gemExtensions(yml.toString('utf8'));
    } catch { /* unreadable metadata is no evidence */ }
  }
  return pkg;
}

/** The `extensions:` list of a YAML gemspec: build files RubyGems runs at install time. */
export function gemExtensions(yml) {
  const m = /^extensions:[ \t]*\n((?:[ \t]*- [^\n]+\n?)+)/m.exec(yml);
  return m ? m[1].split('\n').map(l => l.replace(/^[ \t]*- /, '').replace(/^['"]|['"]$/g, '').trim()).filter(Boolean) : [];
}
