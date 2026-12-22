// All registry traffic goes through one function so Forge (`@forge/api` fetch) and local runs (global fetch) can share code.
// Every call has a hard timeout: one hung registry connection must never stall a scan worker forever.
let impl = globalThis.fetch?.bind(globalThis);
export function setFetch(f) { impl = f; }
const TIMEOUT_MS = Number(globalThis.process?.env?.REGISTRY_TIMEOUT_MS) || 30000;
function withTimeout(p, ms, url, onTimeout) {
  let t; const timer = new Promise((_, rej) => { t = setTimeout(() => { rej(new Error(`timeout after ${ms} ms for ${url}`)); try { onTimeout?.(); } catch { /* best effort */ } }, ms); });
  return Promise.race([p, timer]).finally(() => clearTimeout(t));
}
// 19 Dec: a timeout used to only stop waiting. The request went on in the background, kept its keep-alive socket (32 per
// host since #201) and buffered the body natively: timed-out downloads queued behind zombies, timed out in turn (scan errors
// 1% -> 30% within 4 h, RSS +0.6 GB/30 min outside the heap). Now every request carries an AbortSignal and a timeout aborts it.
const ctl = new WeakMap();
function abortOf(r) { const ac = r && ctl.get(r); return ac ? () => ac.abort() : undefined; }
function read(r, how, ms, url) { return withTimeout(r[how](), ms, url, abortOf(r)); }
// Polite per-host spacing: crates.io's API asks for at most ~1 request/second (its CDN static.crates.io is unlimited).
const SPACING_MS = { 'crates.io': 1000 };
let paceFactor = 1;
/** n threads that each pace on their own: each keeps 1/n of the rate, so together they stay at the host's limit. */
export function setPaceFactor(n) { paceFactor = Math.max(1, Number(n) || 1); }
const nextSlot = new Map();
async function pace(url) {
  let host; try { host = new URL(url).hostname; } catch { return; }
  const gap = SPACING_MS[host] * paceFactor; if (!gap) return;
  const now = Date.now(), slot = Math.max(now, nextSlot.get(host) || 0);
  nextSlot.set(host, slot + gap);
  if (slot > now) await new Promise(r => setTimeout(r, slot - now));
}
// undici's bare "fetch failed" hides the reason in e.cause (18 Dec: ~740/h on the box, no code or host in any log, so DNS vs
// connect vs reset could not be told apart). Keep the message prefix (callers match /fetch failed/) and add code and host.
export function explain(e, url) {
  if (!/^fetch failed$/.test(String(e?.message || ''))) return e;
  const c = e.cause || {}, code = c.code || c.errno || c.name || 'no-cause';
  let host = '?'; try { host = new URL(url).hostname; } catch { /* keep ? */ }
  const err = new Error(`fetch failed (${code} ${host})${c.message && c.message !== code ? `: ${String(c.message).slice(0, 80)}` : ''}`, { cause: e.cause });
  return err;
}
// One retry for transient network failures ("fetch failed", resets); HTTP errors are returned as-is.
async function go(url, init, ms = TIMEOUT_MS) {
  for (let attempt = 0; ; attempt++) {
    await pace(url);
    const ac = new AbortController();
    try { const r = await withTimeout(impl(url, { ...(init || {}), signal: ac.signal }), ms, url, () => ac.abort()); if (r && typeof r === 'object') ctl.set(r, ac); return r; }
    catch (e) { if (attempt >= 1 || !/fetch failed|ECONNRESET|socket hang up|EAI_AGAIN/i.test(String(e?.message) + String(e?.cause?.code || ''))) throw explain(e, url); await new Promise(r => setTimeout(r, 500 + Math.random() * 1000)); }
  }
}
// A body nobody reads keeps its socket and buffers until garbage collection: release it at once.
function drop(r) { try { r.body?.cancel?.().catch(() => {}); } catch { /* already consumed or not a stream */ } }
// Optional extra headers (e.g. the descriptive User-Agent crates.io requires); without them requests are unchanged.
export async function getJson(url, { headers } = {}) {
  const r = await go(url, { headers: { accept: 'application/json', ...(headers || {}) } });
  if (r.status === 404) { drop(r); return null; }
  if (!r.ok) { drop(r); throw new Error(`HTTP ${r.status} for ${url}`); }
  return read(r, 'json', TIMEOUT_MS, url);
}
// Archive bodies: a stall timeout instead of one 60 s deadline for the whole file. 19/20 Dec box: 1,889 downloads timed out
// at 60 s (npm 3.6%, PyPI 11.6%, Open VSX 33% of scans), median 49 MB, in bursts where several big archives shared the
// uplink and all crossed 60 s together while still making progress. Now a body fails only if no bytes arrive for
// DOWNLOAD_IDLE_MS or it takes longer than DOWNLOAD_MAX_MS; archives over ARCHIVE_MAX_BYTES (Content-Length) are refused
// before download (534 MB @paperclipai/server never finished anyway and held that much memory).
const env = globalThis.process?.env || {};
const IDLE_MS = Number(env.DOWNLOAD_IDLE_MS) || 30000;
// 100 s, below the monitor's 120 s JOB_TIMEOUT_MS / STATIC_TIMEOUT_MS: the job timeout only stops waiting, so with a 10 min
// cap (20 Dec 08:19Z, #295/#296) a timed-out big binary kept downloading in the background while its retry started a second
// copy (RSS 1.3 -> 2.7 GB in 60 min). Ending the body first means no zombie download outlives its job.
const MAX_DL_MS = Number(env.DOWNLOAD_MAX_MS) || 100e3;
const MAX_BYTES = Number(env.ARCHIVE_MAX_BYTES) || 256e6;
// Big archives take turns (21 Dec box, 00-05Z: 3,488 "download over 100000 ms", none under 9 MB, median 33 MB, during
// nightly prerelease binary bursts; 108 monitor sockets shared a ~60 Mbit line, ~0.3 MB/s per stream, error rate 11 -> 23%).
// Over BIG_DOWNLOAD_BYTES (Content-Length) a body waits for one of BIG_DOWNLOAD_SLOTS; small archives never wait. The
// 100 s DOWNLOAD_MAX_MS clock covers the wait too, so wait + body never outlive the 120 s job timeout (#298 zombies). A big
// download that waits longer than BIG_DOWNLOAD_WAIT_MS (40 s, leaving >= 60 s of body time) fails as a timeout and retries.
const BIG_BYTES = Number(env.BIG_DOWNLOAD_BYTES) || 8e6;
// Slots are per thread: every scan thread loads its own copy of this module (box: SCAN_THREADS 3 -> 3 big bodies at once).
const BIG_SLOTS = Number(env.BIG_DOWNLOAD_SLOTS) || 1;
const BIG_WAIT_MS = Number(env.BIG_DOWNLOAD_WAIT_MS) || 40e3;
let bigActive = 0;
const bigWaiters = [];
export const bigLane = { get active() { return bigActive; }, get waiting() { return bigWaiters.length; } };
function bigSlot(url, abort) {
  if (bigActive < BIG_SLOTS) { bigActive++; return Promise.resolve(); }
  return new Promise((resolve, reject) => {
    const w = { resolve: () => { clearTimeout(t); bigActive++; resolve(); } };
    const t = setTimeout(() => { const i = bigWaiters.indexOf(w); if (i >= 0) bigWaiters.splice(i, 1); abort?.(); reject(new Error(`download timeout after ${BIG_WAIT_MS} ms waiting for a big-download slot for ${url}`)); }, BIG_WAIT_MS);
    t.unref?.();
    bigWaiters.push(w);
  });
}
function bigRelease() { bigActive--; const w = bigWaiters.shift(); if (w) w.resolve(); }
async function readBody(r, url) {
  const len = Number(r.headers?.get?.('content-length')) || 0;
  if (len > MAX_BYTES) { drop(r); abortOf(r)?.(); throw new Error(`archive too large (${len} bytes > ${MAX_BYTES}) for ${url}`); }
  const start = Date.now();
  if (len <= BIG_BYTES) return readBodyNow(r, url, start);
  try { await bigSlot(url, abortOf(r)); } catch (e) { drop(r); throw e; }
  try { return await readBodyNow(r, url, start); } finally { bigRelease(); }
}
async function readBodyNow(r, url, start) {
  if (!r.body?.getReader) return Buffer.from(await read(r, 'arrayBuffer', TIMEOUT_MS * 2, url));
  const reader = r.body.getReader(), chunks = [], abort = abortOf(r);
  let n = 0;
  for (;;) {
    const { done, value } = await withTimeout(reader.read(), IDLE_MS, url, abort);
    if (done) break;
    chunks.push(Buffer.from(value.buffer, value.byteOffset, value.byteLength)); n += value.byteLength;
    if (n > MAX_BYTES || Date.now() - start > MAX_DL_MS) { abort?.(); try { reader.cancel().catch(() => {}); } catch { /* gone */ } throw new Error(n > MAX_BYTES ? `archive too large (over ${MAX_BYTES} bytes) for ${url}` : `download over ${MAX_DL_MS} ms for ${url}`); }
  }
  return Buffer.concat(chunks, n);
}
export async function getBuffer(url, { headers } = {}) {
  const r = await go(url, headers ? { headers } : undefined, TIMEOUT_MS * 2);
  if (!r.ok) { drop(r); throw new Error(`HTTP ${r.status} for ${url}`); }
  return readBody(r, url);
}
export async function exists(url) {
  const r = await go(url, { headers: { accept: 'application/vnd.npm.install-v1+json' } });
  if (r.status === 404 || !r.ok) { drop(r); return r.status === 404 ? false : null; }
  return read(r, 'json', TIMEOUT_MS, url);
}
/** Bytes start..end (inclusive). A server that ignores Range and sends 200 is cut down here, but only for small files. */
export async function getRange(url, start, end, { headers } = {}) {
  const r = await go(url, { headers: { range: `bytes=${start}-${end}`, ...(headers || {}) } }, TIMEOUT_MS * 2);
  if (!r.ok) { drop(r); throw new Error(`HTTP ${r.status} for ${url}`); }
  const buf = Buffer.from(await read(r, 'arrayBuffer', TIMEOUT_MS * 2, url));
  if (r.status === 206) return buf;
  if (buf.length > 64e6) throw new Error('server ignored Range on a large file');
  return buf.subarray(start, end + 1);
}
