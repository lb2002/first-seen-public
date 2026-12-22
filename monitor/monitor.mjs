#!/usr/bin/env node
// First Seen live monitor: follows every new npm and PyPI release, judges risky ones with a local model,
// commits each flag to a Bitcoin-timestamped ledger, and pushes findings into the First Seen Forge app.
//
// Env: LLAMA_URL (default http://127.0.0.1:8080), DATA_DIR (default ./data), FORGE_INGEST_URL + FORGE_INGEST_KEY (optional),
//      LEDGER_PUSH=1 to git-push DATA_DIR/ledger after each batch, NPM=0 / PYPI=0 to disable a feed, EXTRA=crates,rubygems,openvsx,huggingface to add those feeds.
import { readFileSync, writeFileSync, mkdirSync, appendFileSync, existsSync, readdirSync, statSync, rmSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
const execFileP = promisify(execFile);
import { setDefaultResultOrder } from 'node:dns';
import { monitorEventLoopDelay } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import { scanPackage } from '../src/engine/index.js';
import * as npm from '../src/engine/registry/npm.js';
import * as pypi from '../src/engine/registry/pypi.js';
import { knownMalicious, OSV_ECOSYSTEM } from '../src/engine/registry/osv.js';
import { scoreMeta } from '../src/engine/triage/meta.js';
import { ledgerWorthy, needsClaude, evidence } from '../src/engine/verdict/gate.js';
import { POPULAR } from '../src/engine/triage/typosquat.js';
import { RetryQueue, freshPackument } from './npm-fresh.mjs';
import { addRequeue, takeRequeue } from './requeue.mjs';
import { npmChanges, npmCurrentSeq, pypiRecent, extraRecent, pypiLastSerial, pypiChangelog, rubygemsTimeframe, cratesRecent } from './feeds.mjs';
import { HEADERS as CRATES_HEADERS } from '../src/engine/registry/crates.js';
import { llamaChat } from './llama.mjs';
import { GpuLanes } from './gpu-lanes.mjs';
import { Ledger } from './ledger.mjs';
import * as ots from './ots.mjs';
import { Sealed } from './sealed.mjs';
import { inspect as tsaInspect } from './tsa.mjs';
import { createHash } from 'node:crypto';
import { feedId, median } from '../src/engine/network/feed.js';
import { writeDraft } from './report.mjs';
import { maybeReport, secondOpinion } from './autoreport.mjs';
import { runBench, writeBench, osvTime, osvImport } from './bench.mjs';
import { rebuildDays } from './days.mjs';
import { loadNames, refreshNames } from './neighbors.mjs';
import { loadExtraIocs, refreshIocs } from './iocs-refresh.mjs';
import { parkJob } from './pool.mjs';
import { onPypiMissing, notDue } from './pypi-missing.mjs';
import { useKeepAliveAgent } from './net.mjs';
import { sizeSkip } from './size-skip.mjs';
import { ScanPool } from './scan-pool.mjs';
import { npmHijackShape, pypiHijackShape, BenignMemory } from './hot.mjs';
import { panelOpts, panelSummary } from './panel-opts.mjs';
import { availableParallelism } from 'node:os';
import { knownIocCount, knownIocsBuilt } from '../src/engine/triage/iocs.js';
import { retryDelay } from './retry-policy.mjs';
import { cloudBudget } from './cloud-budget.mjs';
import { errReason } from './err-reason.mjs';

// The box has no IPv6 route; hosts that resolve AAAA first (the OpenTimestamps calendars) failed with 'fetch failed'.
setDefaultResultOrder('ipv4first');
useKeepAliveAgent();
const HERE = dirname(fileURLToPath(import.meta.url));
const DATA = process.env.DATA_DIR || join(HERE, 'data');
// HOT_UPDATES=0: no queue priority for hijack-shaped updates; JUDGE_REUSE=0: always ask the judge again (hot.mjs).
// SHED_AT (default 1500, 0 = off): main queue length from which updates of existing npm/PyPI packages take the static pass.
const SHED_AT = process.env.SHED_AT != null ? Number(process.env.SHED_AT) : 1500;
const HOT_UPDATES = process.env.HOT_UPDATES !== '0', benignMemory = process.env.JUDGE_REUSE === '0' ? null : new BenignMemory();
const RECENT_MS = 6 * 3600e3, NEW_PKG_MS = 72 * 3600e3, SMALL = 20, PER_NAME = 3, FETCHERS = Number(process.env.FETCHERS) || 24;
mkdirSync(DATA, { recursive: true });
const ledger = new Ledger(join(DATA, 'ledger'));
// Held-back warn/block releases: sealed (stamped, unpublished) records, revealed only if OSV or the Hub confirms (monitor/sealed.mjs).
// Every 15 min (and right after a start): an hourly timer reset by each restart left 128 records unstamped on 18 Dec.
const SEALED_FLUSH_MS = Number(process.env.SEALED_FLUSH_MS) || 900e3;
const sealed = process.env.SEALED_WATCH !== 'off' ? new Sealed(join(DATA, 'ledger')) : null;
// One request at a time per GPU; triage and downloads run in parallel around it. The GPU queue is ordered:
// releases of NEW packages (where almost all malware is) go first, then by arrival. A FIFO chain let a burst of
// routed updates (a 37-package campaign, a monorepo release) delay a fresh malicious upload by many minutes.
// LLAMA_URLS=url1,url2: one lane per llama-server (e.g. one per card), same model on each; default LLAMA_URL alone.
const GPU_CALL_MS = Number(process.env.GPU_CALL_MS) || 90000;
const LLAMA_URLS = String(process.env.LLAMA_URLS || process.env.LLAMA_URL || 'http://127.0.0.1:8080').split(',').map(s => s.trim()).filter(Boolean);
const gpu = new GpuLanes(LLAMA_URLS.map(u => llamaChat(u)), { callMs: GPU_CALL_MS, log: (...a) => log(...a) });
const gpuChat = (req, prio = 1, onWait = null, onStart = null, signal = null) => gpu.chat(req, prio, onWait, onStart, signal);
const chat = req => gpuChat(req);
// LEDGER_SECOND_OPINION=off disables the Claude confirmation for flags without a static theft fact (default on).
const NEW_CAP_PER_DAY = process.env.NEW_CAP_PER_DAY != null ? Number(process.env.NEW_CAP_PER_DAY) : 150;
const LEDGER_CONFIRM = process.env.LEDGER_SECOND_OPINION !== 'off', LEDGER_CONF = Number(process.env.LEDGER_SECOND_OPINION_CONF) || 0.7;
const TRIAGE_WORKERS = Number(process.env.TRIAGE_WORKERS) || 10, MAX_QUEUE = Number(process.env.MAX_QUEUE) || 3000;
const statePath = join(DATA, 'state.json');
const state = existsSync(statePath) ? JSON.parse(readFileSync(statePath, 'utf8')) : { since: new Date().toISOString(), npmSeq: null, seen: [], flags: {}, stats: { scanned: 0, judged: 0, flagged: 0 } };
// Cloud overflow (Linus 18 Dec 17:08Z): an update (model priority 1) that has waited CLOUD_AFTER_MS (default 10 min) for
// the GPU is judged by Claude through the Forge app (op chat) instead, at most CLOUD_PER_DAY (default 200) calls per UTC
// day, so the site's 400 Forge model calls/day keep room for merge checks and second opinions. CLOUD_OVERFLOW=0 = off.
const CLOUD_PER_DAY = Number(process.env.CLOUD_PER_DAY) || 200, CLOUD_AFTER_MS = Number(process.env.CLOUD_AFTER_MS) || 600e3;
// New packages and hot releases (prio 0) spill too, after CLOUD_NEW_AFTER_MS (default 3 min; 'off' = never): 20 Dec their
// GPU wait was p90 ~6 min, max 10 min in bursts of new packages, while the daily cloud budget stayed almost unused.
const CLOUD_NEW_AFTER_MS = process.env.CLOUD_NEW_AFTER_MS === 'off' ? null : Number(process.env.CLOUD_NEW_AFTER_MS) || 180e3;
if (process.env.CLOUD_OVERFLOW !== '0' && process.env.FORGE_INGEST_URL && process.env.FORGE_INGEST_KEY) {
  // the budget is reserved per call before it goes out, and at most CLOUD_CONCURRENCY calls run at once (22 Dec rollover burst)
  const budget = cloudBudget(state.stats.cloud ||= {}, CLOUD_PER_DAY);
  gpu.setOverflow({ afterByPrio: { 1: CLOUD_AFTER_MS, ...(CLOUD_NEW_AFTER_MS != null ? { 0: CLOUD_NEW_AFTER_MS } : {}) }, allow: () => budget.take(),
    maxInFlight: Number(process.env.CLOUD_CONCURRENCY) || 4,
    chat: async req => {
      const r = await fetch(process.env.FORGE_INGEST_URL, { method: 'POST', headers: { 'content-type': 'application/json', 'x-first-seen-key': process.env.FORGE_INGEST_KEY }, body: JSON.stringify({ op: 'chat', req }), signal: AbortSignal.timeout(90000) });
      const j = await r.json().catch(() => null);
      if (!r.ok || !j?.response) throw new Error(`forge chat HTTP ${r.status}: ${String(j?.error || '').slice(0, 120)}`);
      return j.response;
    } });
}
// ownReport used to mean "we filed a report"; it now means "the OSV entry came from our report" (set by hand after
// checking the entry's origins). Filing a report first is recorded as reportedBeforeOsv. Migrate old state once.
for (const f of Object.values(state.flags)) if (f.confirmed && f.confirmed.ownReport && !f.confirmed.ownReportChecked) {
  f.confirmed.ownReport = false; f.confirmed.reportedBeforeOsv = !!(f.reportedAt && f.confirmed.published && f.reportedAt < f.confirmed.published); delete f.forgeConfirmed;
}
const seen = new Set(state.seen);
const HF_COOLDOWN_MS = Number(process.env.HF_COOLDOWN_MS) || 20 * 60e3;
const hfLast = new Map(), hfPending = new Map();
// Retractions are appended to DATA/retractions.jsonl and re-applied on every save, so a running monitor can never
// overwrite a retraction made by `--retract` from another process (its in-memory state would otherwise win).
const retractPath = join(DATA, 'retractions.jsonl');
function applyRetractions() {
  if (!existsSync(retractPath)) return 0;
  let n = 0;
  for (const line of readFileSync(retractPath, 'utf8').split('\n')) {
    if (!line.trim()) continue;
    let r; try { r = JSON.parse(line); } catch { continue; }
    let re; try { re = new RegExp(r.match); } catch { continue; }
    for (const f of Object.values(state.flags)) if (!f.confirmed && !f.retracted && Date.parse(f.at) <= Date.parse(r.at) && re.test(`${f.eco}:${f.name}`)) { f.retracted = { at: r.at, why: r.why }; n++; }
  }
  if (n) retractDirty += n;
  return n;
}
let retractDirty = 0;
// Releases handed back by `--requeue` (requeue.mjs): front of the main queue, new-package priority, normal judge + gate.
const requeuePath = join(DATA, 'requeue.jsonl');
function applyRequeue() {
  const got = takeRequeue(requeuePath);
  for (const r of got) {
    seen.add(`${r.eco}:${r.name}@${r.version}`);
    enqueue({ eco: r.eco, name: r.name, version: r.version, prio: 0, queuedAt: Date.now() }, true);
    record('scanned', { k: `${r.eco}:${r.name}@${r.version}`, d: 'requeued', why: r.why || null, at: new Date().toISOString() });
    log(`requeued ${r.eco}:${r.name}@${r.version}${r.why ? ` (${r.why})` : ''}`);
  }
  if (got.length) { state.stats.requeued = (state.stats.requeued || 0) + got.length; judgeLoop(); }
  return got.length;
}
const pidPath = join(DATA, 'monitor.pid');
const monitorRunning = () => { try { const pid = Number(readFileSync(pidPath, 'utf8')); if (!pid || pid === process.pid) return false; process.kill(pid, 0); return true; } catch { return false; } };
// Event-loop lag: a synchronous step (big archive, regex) stalls every feed loop at once; make it visible in stats.
const loopDelay = monitorEventLoopDelay({ resolution: 20 }); loopDelay.enable();
const save = () => { const l = state.stats.loopLag ||= { maxMs: 0 }; const mx = Math.round(loopDelay.max / 1e6); l.lastMaxMs = mx; l.p99Ms = Math.round(loopDelay.percentile(99) / 1e6); if (mx > l.maxMs) { l.maxMs = mx; l.maxAt = new Date().toISOString(); } loopDelay.reset(); applyRetractions(); state.seen = [...seen].slice(-50000); if (queueOwner) state.queue = pendingJobs(); writeFileSync(statePath, JSON.stringify(state)); };
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
const day = () => new Date().toISOString().slice(0, 10);
// errors rows get a timestamp (before 18 Dec they had none, so failures could not be placed in time)
const record = (file, row) => appendFileSync(join(DATA, `${file}-${day()}.jsonl`), JSON.stringify(file === 'errors' && !row.at ? { ...row, at: new Date().toISOString() } : row) + '\n');

/** Cheap gate before downloading anything (Gatekeeper's should_scan): new, small, suspicious-looking or popular. */
function worthScanning(info, now) {
  const popular = POPULAR[info.ecosystem]?.has(info.ecosystem === 'pypi' ? info.name.toLowerCase() : info.name);
  const young = info.createdAt && now - info.createdAt <= NEW_PKG_MS;
  const small = (info.versionCount ?? 99) <= SMALL;
  return popular || young || small || scoreMeta(info, now).score >= 2;
}

// Known malicious names (OpenSSF list + our own flags) for the campaign-sibling routing in judgeOne.
const NAMES_DIR = join(DATA, 'malnames');
let malNames = loadNames(NAMES_DIR);
const addOwnFlags = () => { for (const f of Object.values(state.flags)) if (f.name && !f.retracted && (f.eco === 'npm' || f.eco === 'pypi')) malNames.add(f.eco, f.name); };
addOwnFlags();
const judgeQueue = [];
// Hugging Face repos get their own small queue and workers (18 Dec 13:30Z: big HF repos hit the 120 s job timeout ~8x/min,
// held the shared workers, the main queue sat at MAX_QUEUE and dropped 25-50 npm releases/min). HF can now only slow HF.
const HF_WORKERS = Number(process.env.HF_WORKERS) || 3, HF_MAX_QUEUE = Number(process.env.HF_MAX_QUEUE) || 500;
const HF_JOB_TIMEOUT_MS = Number(process.env.HF_JOB_TIMEOUT_MS) || 60000;
const hfQueue = [];
const queueOf = job => (job.eco === 'huggingface' ? hfQueue : judgeQueue);
const queueFull = eco => (eco === 'huggingface' ? hfQueue.length >= HF_MAX_QUEUE : judgeQueue.length >= MAX_QUEUE);
/** Put a job in its ecosystem's queue: new packages first. */
// Model-queue priority: 0 new packages and hijack-shaped releases, 1 other updates, 2 static lane. Hugging Face asks the model
// at HF_GPU_PRIO (default 2: only when npm/PyPI/crates/... are served; 18 Dec: ~12% of model calls, few finds per call).
const HF_GPU_PRIO = process.env.HF_GPU_PRIO != null ? Number(process.env.HF_GPU_PRIO) : 2;
const gpuPrio = job => (job.hot ? 0 : job.eco === 'huggingface' ? Math.max(job.prio ?? 1, HF_GPU_PRIO) : job.prio ?? 1);
function enqueue(job, front = job.prio === 0 || !!job.hot) { const q = queueOf(job); if (front) q.unshift(job); else q.push(job); }
// Jobs being worked on and errored jobs waiting for their one retry. A release is marked seen when it is QUEUED, so
// before 18 Dec every restart (each deploy) silently lost the whole queue and the jobs in flight: those releases were
// never scanned and never logged (Open VSX audit: 41 of 585 releases 17-18 Dec, clustered at the deploys). The queue is
// now saved with `seen` in the same state write and restored at start.
const running = new Set(), retrying = new Set();
let queueOwner = false; // only the long-running monitor (main) writes the queue; one-shot CLI modes leave it alone
const jobRow = j => ({ eco: j.eco, name: j.name, version: j.version, prio: j.prio ?? 1, queuedAt: j.queuedAt || Date.now(), ...(j.retries ? { retries: j.retries } : {}), ...(j.hardOnly ? { hardOnly: true } : {}), ...(j.hot ? { hot: true } : {}) });
function pendingJobs() { return [...running, ...retrying, ...judgeQueue, ...hfQueue, ...staticQueue].slice(0, MAX_QUEUE + HF_MAX_QUEUE + MAX_STATIC_QUEUE).map(jobRow); }
/** An errored or timed-out job gets one more try a minute later (registry hiccup, restart in the middle of a download).
 *  The retry goes to the FRONT of its queue: the release already waited its turn once. Before (18 Dec), it went to the end:
 *  udclient 7.0.5 (MAL-2026-22056, new package, prio 0) hit 'fetch failed' 61 s after upload, waited 84 min behind the
 *  update backlog and was flagged 24 min after OSV published it instead of ~1 h before. */
// A retried new package / hot release goes to the very front; a retried update goes right after the last new-package or
// hot job, so ~900 fetch failures/h on updates never push new packages back.
function enqueueRetry(job) {
  if (job.prio === 0 || job.hot) return enqueue(job, true);
  const q = queueOf(job); let i = 0;
  while (i < q.length && (q[i].prio === 0 || q[i].hot)) i++;
  q.splice(i, 0, job);
}
// An archive over ARCHIVE_MAX_BYTES (#295) is not retried and never dropped silently: one 'skipped-size' row with its size.
function retryOnce(job, why) {
  const big = sizeSkip(why);
  if (big != null) { state.stats.skippedSize = (state.stats.skippedSize || 0) + 1; record('scanned', { k: `${job.eco}:${job.name}@${job.version}`, d: 'skipped-size', bytes: big, at: new Date().toISOString() }); log(`skipped ${job.eco}:${job.name}@${job.version}: archive ${big} bytes over the size cap`); return false; }
  const delay = retryDelay(job, why);
  if (delay == null) {
    // never drop a release silently: every give-up gets a scanned row + errors row and a counter; new packages also a
    // journal line (updates: ~100/h on a bad hour, too many for the journal)
    const k = `${job.eco}:${job.name}@${job.version}`, isNew = job.prio === 0 || job.hot;
    record('errors', { eco: job.eco, name: job.name, version: job.version, error: `gave up after ${job.retries || 0} retries: ${String(why).slice(0, 120)}`, gaveUp: true });
    record('scanned', { k, d: 'gaveup', err: errReason(why), try: (job.retries || 0) + 1, ...(job.hardOnly ? { so: 1 } : {}), ...(isNew ? { new: 1 } : {}), at: new Date().toISOString() });
    const g = state.stats.retryGaveUp ||= { new: 0, update: 0 }; if (typeof g === 'number') state.stats.retryGaveUp = { new: g, update: 0 };
    state.stats.retryGaveUp[isNew ? 'new' : 'update']++;
    if (isNew) log(`gave up ${k} after ${job.retries || 0} retries (${String(why).slice(0, 120)})`);
    return false;
  }
  const again = { ...jobRow(job), retries: (job.retries || 0) + 1, queuedAt: Date.now() };
  retrying.add(again);
  // static-lane jobs (hardOnly, prio 2) go back to the static queue, never ahead of new packages in the main queue
  const toStatic = again.hardOnly && again.prio === 2;
  setTimeout(() => { retrying.delete(again); if (toStatic) { staticQueue.unshift(again); staticLoop(); } else { enqueueRetry(again); judgeLoop(); } }, delay).unref();
  state.stats.retried = (state.stats.retried || 0) + 1;
  log(`retry ${job.eco}:${job.name}@${job.version} in ${Math.round(delay / 1e3)} s (${String(why).slice(0, 120)})`);
  return true;
}
// Static pass over releases worthScanning() skips (established packages outside the popular list: ~47% of PyPI releases on
// 17 Dec). Account takeovers land exactly there (DataDog 2025/26: 6 of 16 compromised PyPI libraries would have been
// skipped). Own small queue and workers so it never delays new packages; the judge only sees a release with a hard fact,
// a risky pattern new in this release or a registry fact (scanPackage hardOnly). STATIC_ESTABLISHED=pypi,npm or '' (off).
// npm on by default since 18 Dec: 82% of npm releases were skipped unscanned, among them 66 OSV malware versions of
// established packages (@senpi/runtime, fca-eryxenx, @expofp/floorplan); hardOnly routes 64 of them. Measured on 378
// live skipped npm releases: median 0.6 s each, 1 routed to the judge (~8/h at ~3,000 skipped npm releases/h).
const STATIC_ECOS = new Set(String(process.env.STATIC_ESTABLISHED ?? 'pypi,npm').split(',').map(s => s.trim()).filter(Boolean));
const STATIC_WORKERS = Number(process.env.STATIC_WORKERS) || 24, MAX_STATIC_QUEUE = Number(process.env.MAX_STATIC_QUEUE) || 2000;
const STATIC_TIMEOUT_MS = Number(process.env.STATIC_TIMEOUT_MS) || 120e3;
const staticQueue = [];
// The rare routed release waits for the GPU at prio 2 (last): it gives its slot back (as in runPool), so one judge
// backlog cannot stall the static pass for everything behind it. STATIC_PARKED_MAX bounds jobs holding files in memory.
const staticPool = { active: 0, parked: 0 }, STATIC_PARKED_MAX = Number(process.env.STATIC_PARKED_MAX) || 20;
function staticLoop() {
  while (staticPool.active < STATIC_WORKERS && staticQueue.length) {
    staticPool.active++;
    (async () => {
      let parkedExit = false;
      try {
        while (staticQueue.length) {
          const job = staticQueue.shift(), id = `${job.eco}:${job.name}@${job.version}`;
          const st = state.stats.static ||= { queued: 0, scanned: 0, judged: 0, flagged: 0, dropped: 0, errors: 0, ms: 0 };
          const t0 = Date.now(); job.startedAt = t0;
          // time waiting behind the GPU queue (prio 2 = last) does not count; the model call has its own bound (GPU_CALL_MS)
          let timer, waitSince = null, waited = 0, modelSince = null, modelMs = 0;
          const ended = new AbortController(); // the job ended (done, timeout, thread retired): its queued model requests go
          // Parking is full (GPU backlog, prio 2 is served last): do not hold a worker in the GPU queue. Give up the model
          // call here and hand the release to the main queue (front, prio 1), so un-routed static scans keep flowing.
          // 18 Dec 17:20-17:31Z: 10 parked + both workers waiting = +30 static scans in 11 min while the queue grew by 774.
          const jobChat = req => (!job.parked && staticPool.parked >= STATIC_PARKED_MAX)
            ? (job.deferred = true, Promise.reject(new Error('deferred: static lane GPU backlog')))
            : gpuChat(req, job.hot ? 0 : 2, () => { waitSince = Date.now(); if (parkJob(staticPool, job, STATIC_PARKED_MAX)) staticLoop(); }, w => { waited += w; waitSince = null; modelSince = Date.now(); }, ended.signal)
            .finally(() => { if (modelSince) { modelMs += Date.now() - modelSince; modelSince = null; } });
          jobChat.markHot = () => { job.hot = true; };
          const own = () => Date.now() - t0 - waited - modelMs - (waitSince ? Date.now() - waitSince : 0) - (modelSince ? Date.now() - modelSince : 0);
          const guard = new Promise((_, rej) => { timer = setInterval(() => { if (own() > STATIC_TIMEOUT_MS || Date.now() - t0 > 30 * 60e3) rej(new Error(`timeout ${STATIC_TIMEOUT_MS} ms: ${id}`)); }, 2000); timer.unref?.(); });
          try {
            await Promise.race([judgeOne(job, jobChat), guard]); st.scanned++;
            if (job.deferred) { st.deferred = (st.deferred || 0) + 1; enqueue({ eco: job.eco, name: job.name, version: job.version, prio: 1, hardOnly: true, hot: job.hot, queuedAt: Date.now() }, true); judgeLoop(); }
          }
          catch (e) {
            st.errors++; record('errors', { job: id, error: e.message, static: true }); record('scanned', { k: id, d: /^timeout/.test(e.message) ? 'timeout' : 'error', so: 1, err: errReason(e.message), try: (job.retries || 0) + 1, at: new Date().toISOString() });
            // a network error (box uplink drops SYNs: 11% of static npm rows 18 Dec 18:53-20:20Z) gets one more try a minute
            // later at the front of the static queue; a timeout does not (the release is heavy, not unlucky)
            if (!/^timeout/.test(e.message) && retryOnce(job, e.message)) st.retried = (st.retried || 0) + 1;
          }
          finally { clearInterval(timer); ended.abort(); st.ms += own(); }
          // a parked job's slot went to another worker: this one ends here
          if (job.parked) { staticPool.parked--; parkedExit = true; break; }
        }
      } finally { if (!parkedExit) staticPool.active--; }
    })();
  }
}
const scopeFlags = new Map(), scopeSeen = new Map();
async function consider(eco, prefetched, version, now) {
  const key = `${eco}:${prefetched.name || prefetched.info?.name}@${version}`;
  if (seen.has(key)) return;
  seen.add(key);
  const info = (eco === 'pypi' ? pypi : npm).versionInfo(prefetched, version);
  // Per-release audit trail (small: one line per release) so held-out checks can tell "passed" from "never fetched".
  if (!info) { record('scanned', { k: key, d: 'noinfo', at: now.toISOString() }); return; }
  // Update of an existing package that looks like a takeover (hook added, provenance dropped, publisher who was not a
  // maintainer, wheels dropped): full scan, front of the queue and of the model queue, like a new package (hot.mjs).
  const hijack = HOT_UPDATES && info.previousVersion && !(info.createdAt && now - info.createdAt <= NEW_PKG_MS)
    ? (eco === 'pypi' ? pypiHijackShape(prefetched, info) : npmHijackShape(prefetched, info)) : null;
  if (hijack) {
    const h = state.stats.hotUpdates ||= { queued: 0, dropped: 0 };
    if (queueFull(eco)) { h.dropped++; state.stats.dropped = (state.stats.dropped || 0) + 1; record('scanned', { k: key, d: 'dropped', hot: 1, at: now.toISOString() }); return; }
    h.queued++; enqueue({ eco, name: info.name, version: info.version, prio: 1, hot: true, why: hijack.join('; '), queuedAt: Date.now() }); return;
  }
  // Backlog (18 Dec: main queue full 13:30Z-17Z): updates of existing packages get the static pass (model only for a hard
  // fact, a risky pattern new in this release or a registry fact) instead of the full queue. New packages are never shed.
  const young = info.createdAt && now - info.createdAt <= NEW_PKG_MS;
  if (SHED_AT && !young && judgeQueue.length >= SHED_AT && STATIC_ECOS.has(eco) && staticQueue.length < MAX_STATIC_QUEUE) {
    state.stats.shed = (state.stats.shed || 0) + 1;
    (state.stats.static ||= { queued: 0, scanned: 0, judged: 0, flagged: 0, dropped: 0, errors: 0, ms: 0 }).queued++;
    staticQueue.push({ eco, name: info.name, version: info.version, prio: 2, hardOnly: true, shed: true, queuedAt: Date.now() }); staticLoop(); return;
  }
  if (!worthScanning(info, now)) {
    if (STATIC_ECOS.has(eco)) {
      const st = state.stats.static ||= { queued: 0, scanned: 0, judged: 0, flagged: 0, dropped: 0, errors: 0, ms: 0 };
      // Full: drop the OLDEST skipped-release job, not this one. A fresh release is worth more (lead time over OSV), and
      // FIFO at a full queue meant every static scan ran ~50 min late (18 Dec 17:50Z: 2,000 queued at ~37 scans/min).
      if (staticQueue.length >= MAX_STATIC_QUEUE) {
        const i = staticQueue.findIndex(j => !j.shed);
        if (i >= 0) { const old = staticQueue.splice(i, 1)[0]; st.dropped++; record('scanned', { k: `${old.eco}:${old.name}@${old.version}`, d: 'dropped', so: 1, at: now.toISOString() }); }
      }
      if (staticQueue.length < MAX_STATIC_QUEUE) { st.queued++; staticQueue.push({ eco, name: info.name, version: info.version, prio: 2, hardOnly: true, queuedAt: Date.now() }); staticLoop(); return; }
      st.dropped++;
    }
    record('scanned', { k: key, d: 'skip', at: now.toISOString() }); return;
  }
  if (queueFull(eco)) { state.stats.dropped = (state.stats.dropped || 0) + 1; record('scanned', { k: key, d: 'dropped', at: now.toISOString() }); return; }
  // new packages first: that is where most malware is
  const job = { eco, name: info.name, version: info.version, prio: info.createdAt && now - info.createdAt <= NEW_PKG_MS ? 0 : 1, queuedAt: Date.now() }; // packuments can be megabytes: fetch again when judged
  enqueue(job);
}

// SCAN_THREADS (default: cores - 1, at most 3; 0 = scan on the main thread as before): scanPackage runs in worker threads
// (scan-pool.mjs). The main thread keeps feeds, queues, timeouts, the GPU queue, the gate and the ledger.
const SCAN_THREADS = process.env.SCAN_THREADS != null ? Number(process.env.SCAN_THREADS) : Math.min(3, Math.max(0, availableParallelism() - 1));
let scanPool = null;
function scanVia(args, opts, jobChat) {
  if (!SCAN_THREADS || process.argv[2]) return scanPackage(args, { ...opts, chat: jobChat, ...panelOpts(jobChat) });
  scanPool ||= new ScanPool({ threads: SCAN_THREADS, maxJobs: Number(process.env.SCAN_THREAD_JOBS) || 300, drainMs: Number(process.env.SCAN_THREAD_DRAIN_MS) || 90e3, maxDrainMs: Number(process.env.SCAN_THREAD_MAX_DRAIN_MS) || 10 * 60e3, workerData: { dataDir: DATA },
    // Note: --max-old-space-size in NODE_OPTIONS is a process-wide V8 flag and wins over this limit (box 19 Dec: every thread
    // reports heapLimit 1592 MB). Scan-thread heaps stay small (20-180 MB); their cost is native memory per thread.
    resourceLimits: { maxOldGenerationSizeMb: Number(process.env.SCAN_THREAD_HEAP_MB) || 384 }, log });
  return scanPool.scan(args, opts, jobChat);
}

async function judgeOne(job, jobChat = chat) {
  const { eco, name, version, prefetched = null, prio = 1 } = job;
  const now = new Date();
  // A new package named like known malware (one or two edits) goes to the judge even with a clean triage.
  const sibling = prio === 0 && (eco === 'npm' || eco === 'pypi') ? malNames.neighbor(eco, name) : null;
  if (sibling) state.stats.siblingRouted = (state.stats.siblingRouted || 0) + 1;
  // Triage runs on every candidate; the local model only sees the risky ones (score, phantom deps, young deps).
  // Popular releases that add a capability the previous release never had go to the judge (scan.js newCapabilities),
  // at most NEW_CAP_PER_DAY a day (default 150) so a busy day can't fill the GPU queue; past the cap they stay static-only.
  // Established non-popular releases routed by scan.js newSensitive (#241) share the same cap.
  const capDay = new Date().toISOString().slice(0, 10), capSt = state.stats.newCap ||= { day: capDay, routed: 0 };
  if (capSt.day !== capDay) Object.assign(capSt, { day: capDay, routed: 0 });
  const newCapRoute = capSt.routed < NEW_CAP_PER_DAY;
  const r = await scanVia({ ecosystem: eco, name, version }, { now, prefetched, forceJudge: !!sibling, judgeUnpopular: false, escalate: false, skipOsv: true, hardOnly: !!job.hardOnly, recentBenign: benignMemory?.get(eco, name) || null, newCapRoute }, jobChat);
  if (r.newCapabilities?.length || r.newSensitive?.length) { if (r.judged) capSt.routed++; }
  benignMemory?.note(eco, name, version ?? r.version, r);
  if (r.judgeReused) state.stats.judgeReused = (state.stats.judgeReused || 0) + 1;
  if (r.hot && r.judged) state.stats.hotJudged = (state.stats.hotJudged || 0) + 1;
  if (job.hardOnly && r.judged) state.stats.static.judged++;
  state.stats.scanned++; if (r.judged) state.stats.judged++;
  // Per-UTC-day public numbers for the finds page: releases checked per ecosystem and upload -> verdict delay.
  { const day = new Date().toISOString().slice(0, 10), d = (state.stats.days ||= {})[day] ||= { eco: {}, lat: [], judged: 0, n: 0 };
    d.eco[eco] = (d.eco[eco] || 0) + 1; d.n++; if (r.judged) d.judged++;
    const lag = r.publishedAt ? (Date.now() - Date.parse(r.publishedAt)) / 1000 : null;
    if (lag != null && lag >= 0 && lag < 86400) { if (d.lat.length < 2000) d.lat.push(Math.round(lag)); else d.lat[Math.floor(Math.random() * d.n) % 2000] = Math.round(lag); }
    for (const k of Object.keys(state.stats.days)) if (k < new Date(Date.now() - 2 * 86400e3).toISOString().slice(0, 10)) delete state.stats.days[k]; }
  record('scanned', { k: `${eco}:${name}@${version ?? r.version ?? 'latest'}`, d: r.removedByRegistry ? 'removed' : r.decision, j: !!r.judged, v: r.verdict?.verdict || null, c: r.verdict?.confidence ?? null, ts: r.triageScore ?? null, m: r.tiers?.t0_meta?.score ?? null, rl: [...new Set((r.ruleHits || []).map(h => h.rule))].slice(0, 12), f: r.tiers?.t2_facts?.count || 0, ...(sibling ? { nb: sibling } : {}), ...(job.hardOnly ? { so: 1 } : {}), ...(job.hot || r.hot ? { hot: 1 } : {}), ...(r.judgeReused ? { re: r.judgeReused } : {}), gp: gpuPrio(job), ...(r.decision === 'error' ? { err: errReason(r.error), try: (job.retries || 0) + 1 } : {}), ...(job.startedAt ? { qw: job.queuedAt ? job.startedAt - job.queuedAt : null, gw: job.gpuWaited?.() ?? null, dur: Date.now() - job.startedAt } : {}), at: new Date().toISOString() });
  // Live funnel per tier (engine result.tiers): t0 meta score>=2, t1 strong static rule, t2 registry fact, judged = T3, blocked, ledger = T4.
  if (!state.stats.funnel) state.stats.funnelSince = new Date().toISOString();
  const fu = state.stats.funnel ||= { scanned: 0, t0: 0, t1: 0, t2: 0, judged: 0, blocked: 0, ledger: 0 };
  const t = r.tiers || {};
  fu.scanned++;
  if ((t.t0_meta?.score ?? 0) >= 2) fu.t0++;
  if (t.t1_static?.strong?.length > 0) fu.t1++;
  if ((t.t2_facts?.count ?? 0) > 0) fu.t2++;
  if (r.judged) fu.judged++;
  if (r.removedByRegistry) fu.removed = (fu.removed || 0) + 1; // npm security holding packages: already taken down, not our detection
  else if (r.decision === 'block') fu.blocked++;
  if (eco === 'npm' && name.startsWith('@')) { const sc = name.split('/')[0]; scopeSeen.set(sc, (scopeSeen.get(sc) || 0) + 1); }
  if (r.decision === 'pass' || r.decision === 'error' || r.removedByRegistry) { if (r.decision === 'error') { record('errors', { eco, name, version, error: r.error }); retryOnce(job, r.error); } return; }
  // Ledger rules live in the engine (src/engine/verdict/gate.js) so the eval measures exactly what the monitor publishes.
  // A bulk-published scope also stops adding suspicious-only flags after three.
  const scope = eco === 'npm' && name.startsWith('@') ? name.split('/')[0] : null;
  // Publication rule (docs/DECISIONS.md): a fact, a judge, and no veto from Claude. Claude (Forge webtrigger) is asked
  // for every publishable release; an error or a spent cap is no answer and does not hold the flag.
  const gateOpts = { now, scopeReleases: scope ? scopeSeen.get(scope) || 0 : 0 };
  const rr = { ...r, ecosystem: eco, name };
  let strong = ledgerWorthy(rr, gateOpts);
  // needsClaude covers every publishable release, including a SELF_FACTS one that waits for Claude as its judge.
  if (LEDGER_CONFIRM && needsClaude(rr, gateOpts)) {
    const so = await secondOpinion({ eco, name: r.name, version: r.version }, LEDGER_CONF).catch(e => ({ ok: false, why: `second model failed: ${e.message}` }));
    const st = state.stats.secondOpinion ||= { asked: 0, agreed: 0, held: 0, noAnswer: 0 };
    st.asked++;
    rr.secondOpinion = { ok: !!so.ok, why: so.why, ...(so.verdict ? { verdict: { verdict: so.verdict.verdict, confidence: so.verdict.confidence, category: so.verdict.category } } : {}) };
    strong = ledgerWorthy(rr, gateOpts);
    if (!so.verdict) st.noAnswer = (st.noAnswer || 0) + 1;
    if (!strong) { st.held++; log(`HOLD ${eco}:${r.name}@${r.version} (${so.why})`); } else if (so.ok) st.agreed++;
  }
  if (strong && r.decision !== 'block' && scope) { const n = (scopeFlags.get(scope) || 0) + 1; scopeFlags.set(scope, n); if (n > 3) strong = false; }
  if (!strong) {
    const basis = evidence(rr, gateOpts);
    const sd = sealed?.seal(eco, r.name, r.version, r.verdict?.verdict || r.decision, basis, now.toISOString());
    record('watch', { eco, name, version: r.version, decision: r.decision, headline: r.headline, signals: r.signals, basis, ...(sd ? { sealed: sd } : {}), ...(rr.secondOpinion ? { heldBy: rr.secondOpinion.why } : {}), ...(r.panel ? { panel: panelSummary(r.panel) } : {}) });
    return;
  }
  const basis = evidence(rr, gateOpts);
  if (rr.secondOpinion) r.secondOpinion = rr.secondOpinion.why;
  const c = ledger.commit(eco, r.name, r.version, r.verdict?.verdict || r.decision, now.toISOString());
  if (eco === 'npm' || eco === 'pypi') malNames.add(eco, r.name); // later siblings of this flag get judged too
  state.flags[c.digest] = { eco, name: r.name, version: r.version, at: c.at, published: r.publishedAt || null, headline: r.headline, category: r.verdict?.category || null, decision: r.decision, ...(sibling ? { sibling } : {}), ...(r.secondOpinion ? { secondOpinion: r.secondOpinion } : {}), ...(r.panel ? { panel: panelSummary(r.panel) } : {}), basis };
  state.stats.flagged++; if (state.stats.funnel) state.stats.funnel.ledger++; if (job.hardOnly) state.stats.static.flagged++;
  // High-confidence malicious verdicts get an OSV report draft; a human reviews it before anything is submitted.
  if (r.verdict?.verdict === 'malicious' && (r.verdict.confidence ?? 0) >= 0.85 && r.verdict.evidence?.length) {
    const f = state.flags[c.digest];
    writeDraft(DATA, { ...f, digest: c.digest, evidence: r.verdict.evidence, iocs: r.verdict.iocs, trigger: r.verdict.trigger, summary: r.verdict.summary, ruleHits: r.ruleHits, installFiles: r.installFiles });
    f.draft = true;
    // candidate for automatic reporting once its commitment is in a Bitcoin-stamped batch
    f.auto = { verdict: r.verdict, ruleHits: r.ruleHits, installFiles: r.installFiles, signals: r.signals, createdAt: r.createdAt, versionCount: r.versionCount };
  }
  record('flagged', { ...state.flags[c.digest], digest: c.digest, signals: r.signals, evidence: r.verdict?.evidence });
  log(`FLAG ${eco}:${r.name}@${r.version} ${r.headline || ''}`);
  await ingest([{ ecosystem: eco, name: r.name, version: r.version, firstSeenAt: c.at, decision: r.decision, headline: r.headline, category: r.verdict?.category, proof: { sha256: c.digest } }]);
}

/** Tell Forge which flags OSV has confirmed (admin page shows the advisory id and lead time). Retries until Forge accepted it. */
async function syncConfirmed() {
  const todo = Object.entries(state.flags).filter(([, f]) => f.confirmed && !f.retracted && !f.forgeConfirmed);
  for (let i = 0; i < todo.length; i += 50) {
    const batch = todo.slice(i, i + 50);
    const ok = await ingest(batch.map(([digest, f]) => ({ ecosystem: f.eco, name: f.name, version: f.version, firstSeenAt: f.at, decision: 'block', headline: f.headline, category: f.category, confirmed: f.confirmed, proof: { sha256: digest } })));
    if (ok) for (const [, f] of batch) f.forgeConfirmed = new Date().toISOString();
  }
}

async function ingest(findings) {
  const url = process.env.FORGE_INGEST_URL, key = process.env.FORGE_INGEST_KEY;
  if (!url || !key || !findings.length) return;
  try { const r = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json', 'x-first-seen-key': key }, body: JSON.stringify({ op: 'ingest', findings }) }); if (!r.ok) log('ingest HTTP', r.status); return r.ok; }
  catch (e) { log('ingest failed', e.message); return false; }
}

const PYPI_NAME_MS = Number(process.env.PYPI_NAME_MS) || 45000;
function withDeadline(p, ms, what) { let t; return Promise.race([p, new Promise((_, rej) => { t = setTimeout(() => rej(new Error(`deadline ${ms} ms: ${what}`)), ms); })]).finally(() => clearTimeout(t)); }
async function pool(items, n, fn) { const q = [...items]; await Promise.all(Array.from({ length: n }, async () => { while (q.length) { const x = q.shift(); try { await fn(x); } catch (e) { record('errors', { item: String(x).slice(0, 200), error: e.message }); } } })); }

const npmRetry = new RetryQueue();
async function pollNpm(now) {
  if (state.npmSeq == null) { state.npmSeq = await npmCurrentSeq(); log('npm feed starts at seq', state.npmSeq); return; }
  const { names, revs, next } = await npmChanges(state.npmSeq);
  const retry = npmRetry.due(Date.now()).map(it => it.name);
  const fresh = state.stats.npmFresh ||= { cdn: 0, bust: 0, retried: 0, recovered: 0, gaveUp: 0 };
  fresh.evicted = npmRetry.evicted || 0; fresh.retryQueue = npmRetry.size;
  await pool([...new Set([...names, ...retry])], FETCHERS, async name => {
    const rev = revs?.get(name) || npmRetry.rev(name), wasQueued = !!npmRetry.rev(name);
    // A thrown fetch (box uplink drops SYNs: ~11% network errors 18 Dec) used to end in pool()'s catch with no retry while
    // the feed sequence moved on, so the release was lost. It now goes to the same retry queue as a stale answer.
    let p, how;
    try { ({ p, how } = await freshPackument(name, rev, (n, bust) => npm.packument(n, bust ? { bust } : undefined))); }
    catch (e) {
      fresh.fetchErr = (fresh.fetchErr || 0) + 1;
      if (npmRetry.add(name, rev, Date.now())) fresh.retried++;
      else { fresh.gaveUp++; record('scanned', { k: `npm:${name}@?`, d: 'error', rev, error: String(e.message).slice(0, 120), at: now.toISOString() }); }
      return;
    }
    if (how === 'stale') {
      // the CDN does not have the announced revision yet: look again later instead of losing the release
      if (npmRetry.add(name, rev, Date.now())) fresh.retried++;
      else { fresh.gaveUp++; record('scanned', { k: `npm:${name}@?`, d: 'stale', rev, at: now.toISOString() }); }
    } else { fresh[how]++; if (wasQueued) fresh.recovered++; npmRetry.done(name); }
    if (!p?.time) return;
    const recent = Object.keys(p.versions || {}).filter(v => p.time[v] && now - new Date(p.time[v]) <= RECENT_MS && !/^0\.0\.(1-security|0-stage)$/.test(v));
    recent.sort((a, b) => new Date(p.time[b]) - new Date(p.time[a]));
    // Announced as changed but no release to consider: make it visible (udclient 7.0.6, 18 Dec 16:01Z, left no trace at all).
    // Only when a version was published in the window, so metadata-only changes (dist-tags, deprecations) stay quiet.
    if (!recent.length) {
      const last = Object.entries(p.time).filter(([v]) => v !== 'created' && v !== 'modified').sort((a, b) => new Date(b[1]) - new Date(a[1]))[0];
      if (last && now - new Date(last[1]) <= RECENT_MS) record('scanned', { k: `npm:${name}@${last[0]}`, d: 'norecent', rev: rev || null, prev: p._rev || null, nv: Object.keys(p.versions || {}).length, at: now.toISOString() });
    }
    for (const v of recent.slice(0, PER_NAME)) await consider('npm', p, v, now);
  });
  state.npmSeq = next;
  return { n: names.length, retry: retry.length, full: names.length >= 500 };
}

let pypiPrev = null;
/** 404 for an announced PyPI release: retry it (stale CDN), then log it as gone instead of dropping it silently. */
function pypiMissing(name, versions, prev, now) {
  state.pypiRetry ||= {};
  if (onPypiMissing(state.pypiRetry, name, versions, prev, now.getTime()) === 'retry') { state.stats.pypiMissingRetries = (state.stats.pypiMissingRetries || 0) + 1; return; }
  state.stats.pypiGoneBeforeFetch = (state.stats.pypiGoneBeforeFetch || 0) + 1;
  for (const v of (versions.length ? versions : ['?'])) record('scanned', { k: `pypi:${name}@${v}`, d: 'gone', at: now.toISOString() });
  log(`pypi ${name} ${versions.join(',')} announced but gone (404) before our fetch`);
}
async function pollPypi(now) {
  // Primary: the XML-RPC changelog by serial (every upload, no gap after a slow cycle or a restart within the window).
  // Fallback: the RSS feeds, which hold only the last ~10 minutes.
  if (process.env.PYPI_CHANGELOG !== '0') {
    try {
      if (state.pypiSerial == null) { state.pypiSerial = await pypiLastSerial(); log('pypi changelog starts at serial', state.pypiSerial); return; }
      const t0 = Date.now();
      const { releases, next } = await pypiChangelog(state.pypiSerial);
      // Advance the serial at once: one slow project fetch must not hold back the next poll (17 Dec: one hung cycle
      // delayed 7 releases by 4-8 min). Names that fail are retried on the next cycles instead.
      state.pypiSerial = next;
      const prevRetry = state.pypiRetry || {};
      const newNames = new Set(releases.map(r => r.name));
      // 404 retries that are not due yet stay parked (backoff), unless the name has a new upload in this cycle.
      const parked = Object.entries(prevRetry).filter(([n, r]) => notDue(r, now.getTime()) && !newNames.has(n));
      const byName = new Map(Object.entries(prevRetry).filter(([n, r]) => !(notDue(r, now.getTime()) && !newNames.has(n))).map(([n, r]) => [n, [...r.versions]]));
      const tries = Object.fromEntries(Object.entries(prevRetry).map(([n, r]) => [n, r.tries]));
      state.pypiRetry = Object.fromEntries(parked);
      for (const r of releases) { if (!byName.has(r.name)) byName.set(r.name, []); if (!byName.get(r.name).includes(r.version)) byName.get(r.name).push(r.version); }
      await pool([...byName.keys()], FETCHERS, async name => {
        try {
          const p = await withDeadline(pypi.project(name, undefined, { bust: (tries[name] || 0) > 0 }), PYPI_NAME_MS, `pypi project ${name}`);
          if (!p) { pypiMissing(name, byName.get(name), prevRetry[name]?.missing ? prevRetry[name] : undefined, now); return; }
          for (const v of byName.get(name).slice(-PER_NAME)) await consider('pypi', p, v, now);
        } catch (e) {
          const n = (tries[name] || 0) + 1;
          if (n < 3) state.pypiRetry[name] = { versions: byName.get(name), tries: n };
          state.stats.pypiRetries = (state.stats.pypiRetries || 0) + 1;
          throw e;
        }
      });
      const ms = Date.now() - t0;
      if (ms > 30000) { state.stats.pypiSlowCycles = (state.stats.pypiSlowCycles || 0) + 1; log(`pypi changelog cycle took ${Math.round(ms / 1000)} s for ${byName.size} names`); }
      return;
    } catch (e) { state.stats.pypiChangelogErrors = (state.stats.pypiChangelogErrors || 0) + 1; log('pypi changelog failed, using RSS:', String(e.message).slice(0, 120)); }
  }
  const rel = await pypiRecent();
  // updates.xml holds only the last ~10 minutes of releases: if this poll shares nothing with the previous one,
  // releases in between were never seen. Count it so a gap is visible instead of silent.
  const keys = new Set(rel.map(r => `${r.name}@${r.version}`));
  if (pypiPrev && pypiPrev.size && keys.size && ![...keys].some(k => pypiPrev.has(k))) { state.stats.pypiGaps = (state.stats.pypiGaps || 0) + 1; log('pypi feed gap: no overlap with the previous poll'); }
  pypiPrev = keys;
  const names = [...new Set(rel.map(r => r.name))];
  await pool(names, FETCHERS, async name => {
    const p = await withDeadline(pypi.project(name), PYPI_NAME_MS, `pypi project ${name}`);
    if (!p) { pypiMissing(name, rel.filter(r => r.name === name && r.version).map(r => r.version), state.pypiRetry?.[name]?.missing ? state.pypiRetry[name] : undefined, now); return; }
    const versions = rel.filter(r => r.name === name && r.version).map(r => r.version);
    for (const v of (versions.length ? versions : [p.info?.version]).slice(0, PER_NAME)) await consider('pypi', p, v, now);
  });
  return names.length;
}

/** crates.io, RubyGems, Open VSX, Hugging Face: feeds list only new names, so every new release is worth a triage. EXTRA=crates,rubygems,openvsx,huggingface */
async function pollExtra() {
  const ecos = (process.env.EXTRA || '').split(',').map(s => s.trim()).filter(Boolean);
  if (!ecos.length) return 0;
  // RubyGems by time window (gap-free) instead of the 50-entry activity feeds; falls back to them on error.
  const rgWindow = ecos.includes('rubygems') && process.env.RUBYGEMS_TIMEFRAME !== '0';
  // crates.io by recent-updates pages (gap-free) instead of /summary's last 10 updates; falls back to /summary on error.
  const crWindow = ecos.includes('crates') && process.env.CRATES_RECENT !== '0';
  const { releases, errors } = await extraRecent(ecos.filter(e => !(rgWindow && e === 'rubygems') && !(crWindow && e === 'crates')));
  for (const e of errors) log('extra feed failed:', e);
  if (crWindow) {
    const started = new Date();
    try {
      const cr = await cratesRecent(state.cratesFrom, { headers: CRATES_HEADERS });
      releases.push(...cr.releases);
      if (cr.gap) { state.stats.cratesGaps = (state.stats.cratesGaps || 0) + 1; log('crates feed gap: more than 500 updates since the last poll'); }
      state.cratesFrom = new Date(started - 120e3).toISOString(); // overlap; seen dedupes
    } catch (e) {
      state.stats.cratesRecentErrors = (state.stats.cratesRecentErrors || 0) + 1; log('crates recent-updates failed, using /summary:', e.message);
      const fb = await extraRecent(['crates']); releases.push(...fb.releases);
    }
  }
  if (rgWindow) {
    const to = new Date(), from = state.rubygemsFrom || new Date(to - 15 * 60e3).toISOString();
    try {
      const rg = await rubygemsTimeframe(from, to.toISOString());
      releases.push(...rg);
      state.rubygemsFrom = new Date(to - 120e3).toISOString(); // overlap: versions committed late still show up; seen dedupes
    } catch (e) {
      state.stats.rubygemsTimeframeErrors = (state.stats.rubygemsTimeframeErrors || 0) + 1; log('rubygems timeframe failed, using activity feed:', e.message);
      const fb = await extraRecent(['rubygems']); releases.push(...fb.releases);
    }
  }
  // Hugging Face: one scan per repo per HF_COOLDOWN_MS; training jobs push checkpoints every few minutes. The newest
  // commit seen during the cooldown waits in hfPending and is scanned when it ends (it would leave the feed window).
  const now = Date.now();
  for (const [name, r] of hfPending) if (now - (hfLast.get(name) || 0) >= HF_COOLDOWN_MS) { hfPending.delete(name); releases.push({ ...r, pending: true }); }
  let n = 0;
  for (const r of releases) {
    const key = `${r.eco}:${r.name}@${r.version || 'latest'}`;
    if (seen.has(key)) continue;
    if (r.eco === 'huggingface') {
      if (now - (hfLast.get(r.name) || 0) < HF_COOLDOWN_MS) { if (!hfPending.has(r.name) || r.pending) hfPending.set(r.name, r); state.stats.hfDeferred = (state.stats.hfDeferred || 0) + 1; continue; }
      hfLast.set(r.name, now);
      if (hfLast.size > 20000) for (const [k, t] of hfLast) if (now - t > HF_COOLDOWN_MS) hfLast.delete(k);
    }
    seen.add(key); n++;
    if (queueFull(r.eco)) { state.stats.dropped = (state.stats.dropped || 0) + 1; if (r.eco === 'huggingface') state.stats.hfDropped = (state.stats.hfDropped || 0) + 1; record('scanned', { k: key, d: 'dropped', at: new Date().toISOString() }); continue; }
    const job = { eco: r.eco, name: r.name, version: r.version || undefined, prio: r.isNew ? 0 : 1, queuedAt: Date.now() };
    enqueue(job, !!r.isNew);
  }
  return n;
}

// OSV's query index, its /v1/vulns API and its GCS export update at different times (18 Dec 00:50Z: the export had the
// backdated pyhrev times, /v1/query still the old ones). Take the earliest published time any of them shows per id.
// Per advisory: the earliest "published" any OSV source shows (OSV backdates when it merges a source, e.g. OpenSSF's own
// package analysis), and publicAt = when the advisory first became visible in OSV (earliest origin import_time), which
// is the primary lead metric (Linus, 18 Dec): a user could act on it only from then on.
// Both are taken from the origins that list this version (bench.mjs originsFor): an advisory that later grows to cover a
// new release must not date that release back to the advisory's first import (bip39-utils 1.0.1, 18 Dec: -0.4 h).
async function earliestPublished(eco, hits, version) {
  const dir = OSV_ECOSYSTEM[eco];
  return Promise.all(hits.map(async h => {
    if (h.dateOnly || !h.id) return { published: h.published, publicAt: h.published };
    const urls = [`https://api.osv.dev/v1/vulns/${h.id}`, ...(dir ? [`https://storage.googleapis.com/osv-vulnerabilities/${encodeURIComponent(dir)}/${h.id}.json`] : [])];
    const docs = await Promise.all(urls.map(u => fetch(u, { signal: AbortSignal.timeout(20000) }).then(r => r.ok ? r.json() : null).catch(() => null)));
    const withOrigins = docs.filter(j => j?.database_specific?.['malicious-packages-origins']?.length);
    const published = (withOrigins.length ? withOrigins.map(j => osvTime(j, version)) : [h.published, ...docs.map(j => j?.published)]).filter(Boolean).sort()[0] || h.published || null;
    const imports = withOrigins.map(j => osvImport(j, version)).filter(Boolean).map(t => new Date(t).toISOString()).sort();
    return { published, publicAt: imports[0] || published, perVersion: true };
  }));
}
const leadH = (later, at) => (later ? Math.round((Date.parse(later) - Date.parse(at)) / 36e5 * 10) / 10 : null);

/** Hourly: OSV caught up? Then reveal the salt (public proof) and record the lead time. */
/** true when the Hub has disabled a model repo (its own takedown); null when the Hub did not answer. */
async function hubDisabled(name) {
  try {
    const r = await fetch(`https://huggingface.co/api/models/${name.split('/').map(encodeURIComponent).join('/')}?expand[]=disabled`, { signal: AbortSignal.timeout(20000), headers: process.env.HF_TOKEN ? { authorization: `Bearer ${process.env.HF_TOKEN}` } : {} });
    if (!r.ok) return null;
    return (await r.json()).disabled === true;
  } catch { return null; }
}

async function confirm() {
  let n = 0;
  for (const [digest, f] of Object.entries(state.flags)) {
    if (f.retracted || Date.now() - Date.parse(f.at) > 30 * 86400e3) continue;
    const hits = await knownMalicious(f.eco, f.name, f.version);
    if (!hits?.length) {
      // Hugging Face has no OSV ecosystem: the Hub disabling the repo (API field disabled:true, files then answer 401) is
      // its independent confirmation. Labelled as a Hub takedown everywhere, never as an OSV advisory; no lead time.
      if (f.eco === 'huggingface' && !f.confirmed && await hubDisabled(f.name)) {
        const seenAt = new Date().toISOString();
        f.confirmed = { ownReport: false, source: 'hub_takedown', ids: [], published: null, leadHours: null, hubDisabledSeenAt: seenAt };
        ledger.reveal(digest, { osv_ids: [], confirmed_by: 'Hugging Face takedown', hub_disabled_seen_at: seenAt });
        log(`CONFIRMED ${f.eco}:${f.name}@${f.version} by Hugging Face takedown (repo disabled, seen ${seenAt})`);
        n++;
      }
      continue;
    }
    const times = await earliestPublished(f.eco, hits, f.version);
    const published = times.map(t => t.published).filter(Boolean).sort()[0];
    const publicAt = times.map(t => t.publicAt).filter(Boolean).sort()[0] || null;
    // OSV can move "published" earlier when another source is merged in (18 Dec: OpenSSF package-analysis was added to
    // the pyhrev entries and published went from 20:06Z to 18:30Z). Keep the lead honest: re-read confirmed flags and
    // take the earlier time, remembering the one we first saw.
    if (f.confirmed) {
      // public visibility only ever moves earlier (a later read may miss an origin); backfills flags confirmed before it existed
      // A value from before the per-version fix (no publicAtPerVersion) may be another version's import: replace it once.
      const stale = !f.confirmed.publicAtPerVersion;
      if (stale && published && f.confirmed.published && published > f.confirmed.published && !f.confirmed.dateOnly) {
        // the stored "published" was another version's (earlier) time: correct it to this version's, once
        f.confirmed.publishedFirstSeen ||= f.confirmed.published;
        f.confirmed.published = published;
        f.confirmed.leadHours = leadH(published, f.at);
        f.confirmed.reportedBeforeOsv = !!(f.reportedAt && f.reportedAt < published);
        log(`per-version OSV time for ${f.eco}:${f.name}@${f.version}: lead now ${f.confirmed.leadHours}h`);
      }
      if (publicAt && !f.confirmed.dateOnly && (stale || !f.confirmed.publicAt || publicAt < f.confirmed.publicAt)) { if (stale || publicAt !== f.confirmed.publicAt) n++; f.confirmed.publicAt = publicAt; f.confirmed.leadHoursPublic = leadH(publicAt, f.at); f.confirmed.publicAtPerVersion = true; }
      if (published && f.confirmed.published && published < f.confirmed.published && !f.confirmed.dateOnly) {
        f.confirmed.publishedFirstSeen ||= f.confirmed.published;
        f.confirmed.published = published;
        f.confirmed.leadHours = Math.round((Date.parse(published) - Date.parse(f.at)) / 36e5 * 10) / 10;
        f.confirmed.reportedBeforeOsv = !!(f.reportedAt && f.reportedAt < published);
        log(`OSV moved published earlier for ${f.eco}:${f.name}@${f.version}: lead now ${f.confirmed.leadHours}h`);
        n++;
      }
      continue;
    }
    // Day-only advisory dates (RustSec) give no lead in hours: keep the date, leave the lead out of the median.
    const dateOnly = hits.every(h => h.dateOnly);
    f.confirmed = { ownReport: false, reportedBeforeOsv: !!(f.reportedAt && published && f.reportedAt < published), ids: hits.map(h => h.id), published, ...(dateOnly ? { dateOnly: true } : {}), leadHours: published && !dateOnly ? Math.round((Date.parse(published) - Date.parse(f.at)) / 36e5 * 10) / 10 : null, ...(!dateOnly && publicAt ? { publicAt, leadHoursPublic: leadH(publicAt, f.at), publicAtPerVersion: true } : {}) };
    ledger.reveal(digest, { osv_ids: f.confirmed.ids, earliest_public: dateOnly ? published.slice(0, 10) : published, lead_hours: f.confirmed.leadHours, ...(f.confirmed.publicAt ? { osv_public_at: f.confirmed.publicAt, lead_hours_public: f.confirmed.leadHoursPublic } : {}) });
    log(`CONFIRMED ${f.eco}:${f.name}@${f.version} by ${f.confirmed.ids.join(',')} lead ${f.confirmed.leadHours}h`);
    n++;
  }
  n += await confirmSealed();
  await syncConfirmed();
  return n;
}

/** Sealed records: ask OSV on a schedule (1 h .. 30 days after the record); reveal on a MAL advisory or a Hub takedown. */
async function confirmSealed() {
  if (!sealed) return 0;
  let n = 0;
  for (const e of sealed.due()) {
    let confirmed = null;
    const hits = await knownMalicious(e.eco, e.name, e.version);
    if (hits === null && OSV_ECOSYSTEM[e.eco]) continue; // OSV unreachable: retry next hour, keep the check slot
    if (hits?.length) {
      const times = await earliestPublished(e.eco, hits, e.version);
      const published = times.map(t => t.published).filter(Boolean).sort()[0] || null;
      const publicAt = times.map(t => t.publicAt).filter(Boolean).sort()[0] || null;
      confirmed = { ids: hits.map(h => h.id), published, ...(publicAt ? { publicAt } : {}), ...(hits.every(h => h.dateOnly) ? { dateOnly: true } : {}) };
    } else if (e.eco === 'huggingface' && await hubDisabled(e.name)) confirmed = { ids: [], published: null, source: 'hub_takedown', hubDisabledSeenAt: new Date().toISOString() };
    if (confirmed) { sealed.confirm(e, confirmed); n++; log(`CONFIRMED (sealed record, not flagged) ${e.eco}:${e.name}@${e.version} recorded ${e.at} by ${confirmed.ids.join(',') || 'Hugging Face takedown'}`); }
    else sealed.checked(e);
  }
  state.stats.sealed = sealed.stats();
  return n;
}

/** Feed stats, named so a reader cannot mistake them: retractions before the ledger gate existed, model blocks before the gate, reports we filed (not OSV entries we caused). */
const DECISION_SINCE = process.env.DECISION_SINCE || '2026-12-18T09:45:00Z'; // fact+judge+veto rule (#165) deployed
const GATE_SINCE = process.env.GATE_SINCE || '2026-12-16T17:30:00Z'; // engine ledger gate (src/engine/verdict/gate.js) live on the monitor from here
function feedStats(flags, conf) {
  const retracted = flags.filter(([, f]) => f.retracted);
  const before = retracted.filter(([, f]) => Date.parse(f.at) < Date.parse(GATE_SINCE)).length;
  const fu = state.stats.funnel || {};
  return {
    since: state.since, scanned: state.stats.scanned, judged: state.stats.judged,
    flagged: flags.filter(([, f]) => !f.retracted).length,
    retracted: retracted.length, retractedBeforeGate: before, retractedAfterGate: retracted.length - before, gateSince: GATE_SINCE,
    confirmed: conf.length,
    // Ledger precision under the current decision rule (fact + judge + no Claude veto, PR #165, live from DECISION_SINCE):
    // the 17/18 Dec retractions came from older rules, so this is the number to watch going forward.
    sinceDecisionRule: (() => { const t = Date.parse(DECISION_SINCE), fs = flags.filter(([, f]) => Date.parse(f.at) >= t).map(([, f]) => f);
      const c = fs.filter(f => f.confirmed).length, x = fs.filter(f => f.retracted).length;
      return { since: DECISION_SINCE, flagged: fs.length, confirmed: c, retracted: x, open: fs.length - c - x, precisionDecided: c + x ? Math.round(c / (c + x) * 1000) / 1000 : null }; })(),
    // primary lead (Linus, 18 Dec): flag time vs when the advisory first became visible in OSV; medianLeadHours is vs OSV's
    // own (possibly backdated) published time, i.e. roughly vs OpenSSF's automated analysis
    medianLeadHoursPublic: median(conf.filter(([, f]) => !f.confirmed.ownReport).map(([, f]) => f.confirmed.leadHoursPublic).filter(x => x != null)),
    medianLeadHours: median(conf.filter(([, f]) => !f.confirmed.ownReport).map(([, f]) => f.confirmed.leadHours).filter(x => x != null)),
    reportsFiledByUs: flags.filter(([, f]) => f.reportedAt).length,
    unstampedConfirmed: conf.filter(([, f]) => !f.batch).length,
    days: Object.fromEntries(Object.entries(state.stats.days || {}).map(([k, d]) => [k, { checked: d.n, byEcosystem: d.eco, judgedByAI: d.judged, medianSecondsUploadToVerdict: median(d.lat), sample: d.lat.length }])),
    funnel: {
      countedSince: state.stats.funnelSince || null, // the funnel counters were added after the monitor started, so its scanned count is lower than stats.scanned
      scanned: fu.scanned || 0, metaScore2: fu.t0 || 0, strongStaticRule: fu.t1 || 0, registryFact: fu.t2 || 0, judged: fu.judged || 0,
      blockDecisionsBeforeGate: fu.blocked || 0, alreadyRemovedByRegistry: fu.removed || 0, ledger: fu.ledger || 0,
      confirmed: conf.length, retracted: retracted.length,
    },
  };
}

/** Public feed for every First Seen installation: hashed ids for open flags, full proof for confirmed ones. */
function writeFeed() {
  applyRetractions();
  const flags = Object.entries(state.flags);
  const open = flags.filter(([, f]) => !f.confirmed && !f.retracted && Date.now() - Date.parse(f.at) < 30 * 86400e3);
  const conf = flags.filter(([, f]) => f.confirmed);
  const salts = new Map(ledger.salts().map(x => [x.digest, x]));
  const feed = {
    version: 1, updated: new Date().toISOString(),
    about: 'First Seen network feed. flags[].id = sha256("first-seen:v1:<eco>:<name>@<version>"). Every commitment is in a Bitcoin-timestamped batch (OpenTimestamps) under commitments/; batch null = not stamped yet (or, for revealed entries, never stamped because a monitor restart dropped it before its batch). stats.retractedBeforeGate = flags withdrawn as false positives that were raised before the ledger gate went live (gateSince). stats.reportsFiledByUs = reports we filed to OpenSSF, not OSV entries we caused. funnel.blockDecisionsBeforeGate = engine block decisions (static rules, registry facts or the local model) before the ledger gate; funnel.countedSince null = counters started before that field existed; only funnel.ledger entries are published. sealed_revealed[] = releases the gate held back (neither flagged nor blocked) whose salted record was in a stamped sealed-*.txt batch before OSV or a Hugging Face takedown confirmed them: proof we recorded them as suspicious, not a detection we published; they are not counted in stats.confirmed. revealed[].lead_hours_public / stats.medianLeadHoursPublic = primary lead: flag time vs osv_public_at, when the advisory first became visible in OSV (earliest origin import_time). lead_hours / earliest_public = vs OSV published, which OSV backdates to a merged source such as OpenSSF package analysis (secondary).',
    stats: { ...feedStats(flags, conf), ...(sealed ? { sealed: sealed.stats() } : {}) },
    flags: open.map(([digest, f]) => ({ id: feedId(f.eco, f.name, f.version), at: f.at, category: f.category, ...(f.basis ? { basis: f.basis } : {}), commitment: digest, batch: f.batch || null, reported: f.reportPr || null })),
    // Our own public OpenSSF report already names the package, so its proof is shown before OSV confirms it.
    reported: open.filter(([, f]) => /^https:\/\/github\.com\/ossf\/malicious-packages\/pull\/\d+$/.test(f.reportPr || '')).map(([digest, f]) => ({ ecosystem: f.eco, name: f.name, version: f.version, uploaded_at: f.published || null, flagged_at: f.at, category: f.category, report_url: f.reportPr, reported_at: f.reportedAt || null, commitment: digest, batch: f.batch || null, salt: salts.get(digest)?.salt, line: salts.get(digest)?.line })),
    revealed: conf.map(([digest, f]) => ({ ecosystem: f.eco, name: f.name, version: f.version, uploaded_at: f.published || null, flagged_at: f.at, reported: f.reportPr || null, category: f.category, ...(f.confirmed.source === 'hub_takedown' ? { confirmed_by: 'Hugging Face takedown', hub_disabled_seen_at: f.confirmed.hubDisabledSeenAt } : {}), osv_ids: f.confirmed.ids, earliest_public: f.confirmed.published, ...(f.confirmed.publishedFirstSeen ? { osv_published_first_seen: f.confirmed.publishedFirstSeen } : {}), lead_hours: f.confirmed.leadHours, ...(f.confirmed.publicAt ? { osv_public_at: f.confirmed.publicAt, lead_hours_public: f.confirmed.leadHoursPublic } : {}), commitment: digest, batch: f.batch || null, salt: salts.get(digest)?.salt, line: salts.get(digest)?.line })),
    // Releases the gate held back (not flagged, not blocked) whose sealed record OSV or the Hub confirmed later.
    sealed_revealed: sealed ? sealed.feedRows() : [],
  };
  writeFileSync(join(DATA, 'ledger', 'feed.json'), JSON.stringify(feed, null, 1));
}

// OpenTimestamps proofs start "pending" at the calendars; once a calendar's Bitcoin transaction confirms (a few hours)
// the proof is upgraded to a Bitcoin block attestation, then checked against the block's merkle root at two independent
// explorers. Batches without a proof (all calendars down at flush time) are stamped again. The result is published as
// ledger/proofs.json, so anyone can see which batches are Bitcoin-confirmed and which are still pending.
const STALE_MS = 12 * 3600e3;
// A batch still without a Bitcoin attestation after RESUBMIT_MS is resubmitted to the calendars its proof does not name
// (18 Dec: 054324 had only catallaxy + finney, which were slow). The old attestations stay untouched. Batches from before
// PROTECT_BEFORE (the 16 Dec proofs that judges already checked) are never modified.
const RESUBMIT_MS = 3 * 3600e3, PROTECT_BEFORE = 'commitments/2026-12-17/';
async function upgradeProofs() {
  const ldir = join(DATA, 'ledger'), root = join(ldir, 'commitments');
  const sumPath = join(ldir, 'proofs.json');
  const prev = existsSync(sumPath) ? Object.fromEntries(JSON.parse(readFileSync(sumPath, 'utf8')).batches.map(b => [b.batch, b])) : {};
  const out = { upgraded: 0, restamped: 0, resubmitted: 0, pending: 0, bitcoin: 0, verified: 0, failed: 0, stale: [] };
  const batches = [];
  if (existsSync(root)) for (const day of readdirSync(root).sort()) for (const f of readdirSync(join(root, day)).filter(x => x.endsWith('.txt')).sort()) {
    const rel = `commitments/${day}/${f}`, path = join(root, day, f), otsPath = path + '.ots';
    const text = readFileSync(path), row = { batch: rel, sha256: createHash('sha256').update(text).digest('hex'), created: prev[rel]?.created || statSync(path).mtime.toISOString() };
    if (!existsSync(otsPath)) { if (await ledger.stampBatch(path)) { out.restamped++; row.restamped_at = new Date().toISOString(); } }
    else if (prev[rel]?.restamped_at) row.restamped_at = prev[rel].restamped_at;
    if (Date.now() - statSync(path).mtimeMs < 2 * 3600e3) await ledger.stampTsa(path); // late retry: still bounds the time
    for (const n of ['digicert', 'sectigo']) if (existsSync(`${path}.${n}.tsr`)) (row.tsa ||= {})[n] = tsaInspect(readFileSync(`${path}.${n}.tsr`), createHash('sha256').update(text).digest()).genTime;
    if (!existsSync(otsPath)) { row.status = 'missing'; out.failed++; batches.push(row); continue; }
    let proof = readFileSync(otsPath);
    try {
      let att = ots.attestations(ots.parse(proof).ts);
      if (!att.some(a => a.type === 'bitcoin')) {
        const u = await ots.upgrade(proof);
        if (u.proof) { writeFileSync(otsPath, u.proof); proof = u.proof; out.upgraded++; att = ots.attestations(ots.parse(proof).ts); }
      }
      if (prev[rel]?.resubmitted) row.resubmitted = prev[rel].resubmitted;
      if (!att.some(a => a.type === 'bitcoin') && rel >= PROTECT_BEFORE && Date.now() - Date.parse(row.created) > RESUBMIT_MS) {
        const x = await ots.extend(proof, text);
        if (x.proof) {
          writeFileSync(otsPath, x.proof); proof = x.proof; att = ots.attestations(ots.parse(proof).ts); out.resubmitted++;
          row.resubmitted = { at: new Date().toISOString(), calendars: [...(row.resubmitted?.calendars || []), ...x.added].sort() };
          log(`ots: resubmitted ${rel} to ${x.added.join(', ')} (still pending after ${((Date.now() - Date.parse(row.created)) / 3600e3).toFixed(1)} h)`);
        }
        if (x.errors.length) log(`ots: resubmit ${rel}: ${x.errors.join('; ')}`);
      }
      row.calendars = [...new Set(att.filter(a => a.type === 'pending').map(a => a.uri))].sort();
      if (att.some(a => a.type === 'bitcoin')) {
        out.bitcoin++;
        const heights = att.filter(a => a.type === 'bitcoin').map(a => a.height);
        if (prev[rel]?.bitcoin?.verified && prev[rel].bitcoin.height === Math.min(...heights)) row.bitcoin = prev[rel].bitcoin;
        else { const v = await ots.verify(proof, text); row.bitcoin = v.ok ? { height: v.height, block_time: v.time, block_hash: v.blockHash, verified: true, verified_by: v.explorers.map(e => new URL(e.api).host), verified_at: new Date().toISOString() } : { height: Math.min(...heights), verified: false, why: v.reason }; }
        if (row.bitcoin.verified) out.verified++;
        row.status = row.bitcoin.verified ? 'bitcoin' : 'bitcoin-unverified';
      } else {
        out.pending++; row.status = 'pending';
        if (Date.now() - Date.parse(row.created) > STALE_MS) out.stale.push(rel);
      }
    } catch (e) { out.failed++; row.status = 'error'; row.error = e.message; log('ots check failed', rel, e.message); }
    batches.push(row);
  }
  writeFileSync(sumPath, JSON.stringify({ updated: new Date().toISOString(), about: 'Status of every ledger batch. status bitcoin = the .ots proof carries a Bitcoin block attestation whose merkle root two independent explorers confirmed; block_time is the latest moment the batch can have been created. pending = calendars have the batch, Bitcoin confirmation usually follows within hours. Verify yourself: node verify.mjs --all', summary: { ...out, stale: out.stale.length, batches: batches.length }, batches }, null, 1));
  if (out.stale.length) log(`ALERT ots: ${out.stale.length} batches older than 12 h still without a Bitcoin attestation: ${out.stale.slice(0, 5).join(', ')}`);
  return out;
}

// Async and serialized: the old execFileSync pull+push blocked the event loop (17 Dec: 12.5 s stall after a batch,
// delaying every feed loop and the judge). A push requested while one runs is folded into one more run.
let pushing = null, pushAgain = false;
function push() {
  if (process.env.LEDGER_PUSH !== '1') return Promise.resolve();
  if (pushing) { pushAgain = true; return pushing; }
  pushing = (async () => {
    const dir = join(DATA, 'ledger'), g = (...a) => execFileP('git', ['-C', dir, ...a], { timeout: 120000 });
    do {
      pushAgain = false;
      const t0 = Date.now();
      try {
        await g('add', '-A', ...['commitments', 'revealed', 'revealed-sealed', 'feed.json', 'proofs.json', 'bench.json', 'bench-history.json'].filter(f => existsSync(join(dir, f))));
        try { await g('commit', '-qm', `ledger ${new Date().toISOString()}`); } catch (e) { if (!/nothing to commit|no changes added/.test(String(e.stdout) + String(e.stderr))) throw e; }
        try { await g('pull', '-q', '--rebase', '--autostash'); } catch {}
        await g('push', '-q');
        const ms = Date.now() - t0; if (ms > 5000) log(`ledger push took ${Math.round(ms / 1000)} s`);
      } catch (e) { log('ledger push skipped:', String(e.stderr || e.message).slice(0, 120)); }
    } while (pushAgain);
  })().finally(() => { pushing = null; });
  return pushing;
}

// Worker pool that refills on every call: a moment of empty queue must not shrink the pool for good,
// and a hung registry/tarball fetch must not hold a worker forever.
const JOB_TIMEOUT_MS = Number(process.env.JOB_TIMEOUT_MS) || 120000;
let lastSave = 0;
const pools = [
  { q: judgeQueue, max: () => TRIAGE_WORKERS, timeout: JOB_TIMEOUT_MS, active: 0, parked: 0 },
  { q: hfQueue, max: () => HF_WORKERS, timeout: HF_JOB_TIMEOUT_MS, active: 0, parked: 0 },
];
// A job that waits for the (single, serial) GPU gives its worker slot back, so triage of the next releases goes on
// while routed releases queue for the model. Before, 10 workers sat in the GPU queue whenever a few risky releases came
// in together, triage stopped, the main queue hit MAX_QUEUE and releases were dropped (18 Dec 11-14Z: npm 704,
// crates 444, PyPI 71). PARKED_MAX bounds the parked jobs: each still holds its unpacked files in memory.
const PARKED_MAX = Number(process.env.PARKED_MAX) || 40;
const parkSlot = (pool, job) => parkJob(pool, job, PARKED_MAX);
const withTimeout = (p, ms, what) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error(`timeout ${ms} ms: ${what}`)), ms).unref())]);
function judgeLoop() { for (const p of pools) runPool(p); }
function runPool(pool) {
  const { q: queue, timeout: JOB_TIMEOUT_MS } = pool;
  while (pool.active < pool.max() && queue.length) {
    pool.active++;
    (async () => {
      let parkedExit = false;
      try {
        while (queue.length) {
          const job = queue.shift(), id = `${job.eco}:${job.name}@${job.version}`;
          running.add(job);
          // The job timeout counts the job's own work (downloads, triage, its judge call), not time spent waiting in
          // the GPU queue: before, a judge backlog over 2 min turned routed releases into 'timeout' errors, never judged.
          // The model call itself is excluded too (it has its own bound, GPU_CALL_MS): judged Open VSX bundles took
          // p90 115 s on the box, and 42 of 45 Open VSX timeouts 17-18 Dec were exactly the routed (risky) releases.
          let waitSince = null, waited = 0, modelSince = null, modelMs = 0;
          const ended = new AbortController(); // the job ended (done, timeout, thread retired): its queued model requests go
          const jobChat = req => gpuChat(req, gpuPrio(job), () => { waitSince = Date.now(); if (parkSlot(pool, job)) runPool(pool); }, w => { waited += w; waitSince = null; modelSince = Date.now(); }, ended.signal)
            .finally(() => { if (modelSince) { modelMs += Date.now() - modelSince; modelSince = null; } });
          jobChat.markHot = () => { job.hot = true; }; // scanPackage found a hijack-shaped release: model queue at new-package priority
          const started = Date.now(); job.startedAt = started; job.gpuWaited = () => waited;
          const own = () => Date.now() - started - waited - modelMs - (waitSince ? Date.now() - waitSince : 0) - (modelSince ? Date.now() - modelSince : 0);
          const guard = new Promise((_, rej) => { const t = setInterval(() => { if (own() > JOB_TIMEOUT_MS || Date.now() - started > 30 * 60e3) { clearInterval(t); rej(new Error(`timeout ${JOB_TIMEOUT_MS} ms: ${id}`)); } }, 2000); t.unref(); job.clear = () => clearInterval(t); });
          try { await Promise.race([judgeOne(job, jobChat), guard]); } catch (e) {
            record('errors', { job: id, error: e.message });
            // visible in the per-release audit trail too (before, a timed-out release had no scanned row at all)
            record('scanned', { k: id, d: /^timeout/.test(e.message) ? 'timeout' : 'error', err: errReason(e.message), try: (job.retries || 0) + 1, ...(job.prio === 0 || job.hot ? { new: 1 } : {}), at: new Date().toISOString() });
            retryOnce(job, e.message);
          } finally { job.clear?.(); ended.abort(); running.delete(job); }
          if (job.queuedAt) { const q = state.stats.queue ||= { n: 0, waitMs: 0, maxWaitMs: 0, newN: 0, newWaitMs: 0 }; const w = started - job.queuedAt; q.n++; q.waitMs += w; q.maxWaitMs = Math.max(q.maxWaitMs, w); if (job.prio === 0) { q.newN++; q.newWaitMs += w; } if (job.hot) { q.hotN = (q.hotN || 0) + 1; q.hotWaitMs = (q.hotWaitMs || 0) + w; } }
          if (Date.now() - lastSave > 60e3) { lastSave = Date.now(); save(); }
          // A parked job's slot went to another worker: this one ends here (its count is no longer in pool.active).
          if (job.parked) { pool.parked--; parkedExit = true; break; }
        }
      } finally { if (!parkedExit) pool.active--; if (!pools.some(p => p.active)) save(); judgeLoop(); }
    })();
  }
}

// Watchdog (18 Dec 07:39-10:55Z an eval on the live llama-server doubled every model call, 13 -> 27-35 s, for 3 h before
// anyone noticed; the backlog took the rest of the day). Every progress tick: model seconds per call over the last tick vs
// the median of earlier ticks, and the main queue length. An alert goes to the journal ('ALERT') and stats.alerts
// (health checks and the admin page read stats).
const wd = { ticks: [], last: null };
function watchdog(now = Date.now()) {
  const g = gpu.snapshot(), alerts = [];
  if (wd.last && g.calls > wd.last.calls) {
    const per = (g.runMs - wd.last.runMs) / (g.calls - wd.last.calls) / 1000;
    const base = wd.ticks.length >= 3 ? [...wd.ticks].sort((a, b) => a - b)[wd.ticks.length >> 1] : null;
    if (base && g.calls - wd.last.calls >= 5 && per > base * 1.8) alerts.push(`model calls ${per.toFixed(1)} s each vs usual ${base.toFixed(1)} s: something else is using the GPU (eval on the live llama-server?)`);
    if (g.calls - wd.last.calls >= 5) { wd.ticks.push(per); if (wd.ticks.length > 36) wd.ticks.shift(); }
  }
  wd.last = { calls: g.calls, runMs: g.runMs };
  if (judgeQueue.length >= MAX_QUEUE * 0.8) alerts.push(`main queue ${judgeQueue.length} of ${MAX_QUEUE}: updates wait, releases will be dropped soon`);
  if (g.queued >= 40) alerts.push(`${g.queued} releases waiting for the model`);
  for (const a of alerts) log('ALERT', a);
  state.stats.alerts = alerts.length ? { at: new Date(now).toISOString(), list: alerts } : null;
  return alerts;
}

async function main() {
  try { rebuildDays(state.stats.days ||= {}, DATA); } catch (e) { log('stats.days rebuild failed:', e.message); }
  writeFileSync(pidPath, String(process.pid));
  // Releases that were queued or in flight when the last run stopped (they are already in `seen`, so no feed brings them back).
  if (Array.isArray(state.queue) && state.queue.length) {
    const keys = new Set([...judgeQueue, ...hfQueue].map(j => `${j.eco}:${j.name}@${j.version}`));
    const back = state.queue.filter(j => j && j.eco && j.name && !keys.has(`${j.eco}:${j.name}@${j.version}`));
    for (const j of back) { if (j.hardOnly) staticQueue.push(j); else enqueue(j); }
    if (staticQueue.length) staticLoop();
    state.stats.restoredQueue = (state.stats.restoredQueue || 0) + back.length;
    log(`restored ${back.length} queued releases from the last run`);
  }
  delete state.queue; queueOwner = true;
  // A stop during an async ledger push can leave git's index.lock behind; no git runs from us yet, so it is stale.
  { const lock = join(DATA, 'ledger', '.git', 'index.lock'); if (existsSync(lock)) { rmSync(lock, { force: true }); log('removed stale ledger index.lock'); } }
  if (applyRetractions()) { writeFeed(); save(); }
  // Commitments wait in memory until the next batch; a restart used to drop them, leaving flags with no Bitcoin stamp.
  // Re-queue open flags without a batch. Already revealed ones stay unstamped: a stamp after the reveal proves nothing.
  if (ledger.loadPending()) log(`restored ${ledger.pending.length} commitments that were waiting for a batch`);
  const requeue = Object.entries(state.flags).filter(([d, f]) => !f.batch && !f.retracted && !f.confirmed && !ledger.pending.includes(d)).map(([d]) => d);
  if (requeue.length) { ledger.pending.push(...requeue); log(`re-queued ${requeue.length} unstamped commitments for the next batch`); }
  log(`First Seen monitor. data=${DATA} llama=${process.env.LLAMA_URL || 'http://127.0.0.1:8080'} forge=${process.env.FORGE_INGEST_URL ? 'on' : 'off'}`);
  // Feeds poll in their own loops: one sequential cycle (npm packuments, then PyPI, then the rest, then a 60 s
  // sleep) left the npm feed about 5 minutes behind. npm continues at once while pages are full.
  const sleep = ms => new Promise(r => setTimeout(r, ms));
  const loop = async (what, fn, idleMs) => { for (;;) { let busy = false; try { busy = !!(await fn(new Date())); } catch (e) { log(`${what} poll failed:`, e.message); } judgeLoop(); await sleep(busy ? 500 : idleMs); } };
  if (process.env.NPM !== '0') loop('npm', async now => { const r = await pollNpm(now); if (r?.n) log(`npm: ${r.n} changed names, queue ${judgeQueue.length}`); return r?.full; }, Number(process.env.NPM_POLL_MS) || 15000);
  if (process.env.PYPI !== '0') loop('pypi', async now => { await pollPypi(now); return false; }, Number(process.env.PYPI_POLL_MS) || 20000);
  loop('extra', async () => { const n = await pollExtra(); if (n) log(`extra ecosystems: ${n} new releases, queue ${judgeQueue.length}, hf queue ${hfQueue.length}`); return false; }, 120000);
  let lastSealed = 0, lastFlush = Date.now(), lastConfirm = 0, lastNames = 0, lastIocs = 0, lastBench = state.lastBench ? Date.parse(state.lastBench) : 0;
  const iocState = loadExtraIocs(DATA);
  log(`known IOCs: ${knownIocCount()} (bundled list built ${knownIocsBuilt()}, ${iocState.entries.length} added from OSV since)`);
  applyRequeue();
  for (;;) {
    const now = new Date();
    applyRequeue();
    judgeLoop();
    // Flags go into a stamped batch within about a minute (flags are rare), so the proof stays close to the detection
    // time; the progress log keeps its 10-minute rhythm.
    if (ledger.pending.length || Date.now() - lastFlush > 600e3) {
      const pendingDigests = [...ledger.pending];
      const b = await ledger.flush();
      if (b) {
        for (const d of pendingDigests) if (state.flags[d]) state.flags[d].batch = b;
        log('ledger batch', b, 'stamped in Bitcoin (pending)'); writeFeed(); push();
        // hash first, then report: only flags whose commitment is already published and stamped
        for (const d of pendingDigests) {
          const f = state.flags[d]; if (!f?.auto) continue;
          const a = f.auto; delete f.auto;
          try {
            const res = await maybeReport(state, d, { verdict: a.verdict, ruleHits: a.ruleHits, installFiles: a.installFiles, signals: a.signals }, { ecosystem: f.eco, name: f.name, createdAt: a.createdAt ? new Date(a.createdAt) : null, versionCount: a.versionCount }, { dataDir: DATA, log });
            f.autoreport = { ...res, at: new Date().toISOString() };
            record('autoreport', { eco: f.eco, name: f.name, version: f.version, ...res });
          } catch (e) { f.autoreport = { result: 'error', why: e.message }; log('autoreport check failed:', e.message); }
        }
        writeFeed(); push();
      }
      if (sealed && Date.now() - lastSealed > SEALED_FLUSH_MS) { lastSealed = Date.now(); try { const sb = await sealed.flush(p => ledger.stampBatch(p)); if (sb) { log(`sealed batch ${sb.rel}: ${sb.n} held-back releases recorded (unpublished)`); push(); } } catch (e) { log('sealed batch failed:', e.message); } }
      if (Date.now() - lastFlush > 600e3) { lastFlush = Date.now();
      state.stats.gpu = gpu.snapshot();
      { const m = process.memoryUsage(), mb = x => Math.round(x / 1048576); state.stats.mem = { rss: mb(m.rss), heapUsed: mb(m.heapUsed), external: mb(m.external), arrayBuffers: mb(m.arrayBuffers), at: new Date().toISOString(), ...(scanPool ? { threads: scanPool.memory() } : {}) }; } // rss is the whole process; heap/external per thread
      state.stats.hfQueue = hfQueue.length; watchdog(); if (scanPool) state.stats.scanThreads = { threads: SCAN_THREADS, ...scanPool.stats, inflight: scanPool.load(), parked: pools.map(p => p.parked) }; log('progress', JSON.stringify(state.stats), 'queue', judgeQueue.length, 'hf queue', hfQueue.length);
      { const fu = state.stats.funnel || {}; const fl = Object.values(state.flags); log('funnel', `scanned=${fu.scanned || 0} t0=${fu.t0 || 0} t1=${fu.t1 || 0} t2=${fu.t2 || 0} judged=${fu.judged || 0} blocked=${fu.blocked || 0} removed=${fu.removed || 0} ledger=${fu.ledger || 0} confirmed=${fl.filter(f => f.confirmed).length} retracted=${fl.filter(f => f.retracted).length}`); } }
    }
    if (Date.now() - lastConfirm > 3600e3) { try { const n = await confirm(); writeFeed(); if (n) push(); } catch (e) { log('confirm failed:', e.message); }
      try { const u = await upgradeProofs(); state.stats.ots = { ...u, stale: u.stale.length, at: new Date().toISOString() }; log(`ots: ${u.bitcoin} batches in Bitcoin (${u.verified} verified at 2 explorers), ${u.pending} pending, ${u.upgraded} upgraded now, ${u.restamped} restamped, ${u.failed} failed`); push(); } catch (e) { log('ots upgrade pass failed:', e.message); } lastConfirm = Date.now(); log('stats', JSON.stringify(state.stats), 'queue', judgeQueue.length); }
    if (process.env.MALNAMES !== '0' && Date.now() - lastNames > 24 * 3600e3) { lastNames = Date.now(); refreshNames(NAMES_DIR).then(() => { malNames = loadNames(NAMES_DIR); addOwnFlags(); log(`known malicious names: ${malNames.size}`); }, e => log('malicious names refresh failed:', String(e.message).slice(0, 120))); }
    // indicators from OSV advisories published since the engine's bundled list (campaigns reuse their servers)
    if (process.env.KNOWN_IOCS !== '0' && Date.now() - lastIocs > 3600e3) { lastIocs = Date.now(); refreshIocs(DATA, iocState).then(r => { state.stats.knownIocs = { added: r.added, extra: r.total, at: new Date().toISOString() }; if (r.added) { log(`known IOCs: +${r.added} from OSV (extra ${r.total})`); scanPool?.broadcast({ type: 'iocs', dataDir: DATA }); } }, e => log('known IOC refresh failed:', String(e.message).slice(0, 120))); }
    // daily live benchmark against fresh OSV malware advisories (monitor/bench.mjs), published as bench.json
    if (process.env.BENCH !== '0' && Date.now() - lastBench > 24 * 3600e3) { lastBench = Date.now(); state.lastBench = new Date().toISOString(); runBench({ dataDir: DATA, flags: state.flags, log }).then(b => { writeBench(join(DATA, 'ledger'), b); state.stats.bench = { at: b.at, ...b.outcome, recallSeen: b.recallSeen }; push(); }, e => log('bench failed:', String(e.message).slice(0, 160))); }
    applyRetractions(); if (retractDirty) { log(`applied ${retractDirty} queued retractions`); retractDirty = 0; writeFeed(); push(); }
    save();
    await new Promise(r => setTimeout(r, 60000));
  }
}

if (process.argv[2] === '--bench') { const b = await runBench({ dataDir: DATA, flags: state.flags, log, windowDays: Number(process.argv[3]) || 7 }); if (process.argv.includes('--write')) { writeBench(join(DATA, 'ledger'), b); await push(); } console.log(JSON.stringify(b, null, 1)); process.exit(0); }
if (process.argv[2] === '--upgrade-ots') { const u = await upgradeProofs(); log('ots', JSON.stringify(u)); await push(); process.exit(0); }
if (process.argv[2] === '--once-extra') { process.env.EXTRA ||= 'crates,rubygems,openvsx,huggingface'; log('new', await pollExtra()); const jobs = [...judgeQueue, ...hfQueue].slice(0, Number(process.argv[3] || 8)); for (const j of jobs) { const r = await scanPackage({ ecosystem: j.eco, name: j.name, version: j.version }, { now: new Date(), skipOsv: true, judgeUnpopular: false }); console.log(`${j.eco}:${j.name}@${r.version} ${r.decision} score=${r.triageScore ?? '-'} ${r.error || (r.staticRules || []).join(',')}`); } process.exit(0); }
// Retract open flags judged false positives (stop the monitor first): they leave the network feed and the stats,
// but their Bitcoin-stamped commitments stay in the ledger, so the retraction itself is auditable.
if (process.argv[2] === '--retract') {
  const re = new RegExp(process.argv[3]), why = process.argv[4] || 'false positive';
  // Only flags that exist now are retracted (at = now); a later re-flag of the same name stays visible.
  appendFileSync(retractPath, JSON.stringify({ match: re.source, why, at: new Date().toISOString() }) + '\n');
  if (monitorRunning()) log(`queued retraction ${re}: the running monitor applies it at its next save (within 10 min) and rewrites the feed`);
  else { const n = applyRetractions(); writeFeed(); save(); log(`retracted ${n} flags matching ${re}`); }
  // Same retraction in the Forge findings store, so the Jira admin page and Rovo stop showing them.
  if (process.env.FORGE_INGEST_URL && process.env.FORGE_INGEST_KEY) {
    try { const r = await fetch(process.env.FORGE_INGEST_URL, { method: 'POST', headers: { 'content-type': 'application/json', 'x-first-seen-key': process.env.FORGE_INGEST_KEY }, body: JSON.stringify({ op: 'retract', match: process.argv[3], why }) }); log('forge retract', r.status, await r.text()); }
    catch (e) { log('forge retract failed', e.message); }
  }
  process.exit(0);
}
// Judge releases again through the running monitor (e.g. after a gate fix): `--requeue npm:name@1.2.3 [...] [--why text]`.
if (process.argv[2] === '--requeue') {
  const wi = process.argv.indexOf('--why'), why = wi > 0 ? process.argv[wi + 1] || '' : '';
  const keys = process.argv.slice(3, wi > 0 ? wi : undefined);
  for (const k of keys) { const r = addRequeue(requeuePath, k, why); log(`requeue ${r.eco}:${r.name}@${r.version}`); }
  log(monitorRunning() ? 'the running monitor takes them within a minute' : 'monitor not running: taken at its next start');
  process.exit(0);
}
if (process.argv[2] === '--once-pypi') { await pollPypi(new Date()); log('candidates', judgeQueue.length); console.log(judgeQueue.slice(0, 10).map(j => `${j.eco}:${j.name}@${j.version}`)); process.exit(0); }
main();
