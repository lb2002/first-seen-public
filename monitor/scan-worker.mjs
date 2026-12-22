// One scan thread of the monitor (scan-pool.mjs). Runs scanPackage off the main thread: download, gunzip, tar and the
// content rules are synchronous CPU work, and on the 4-core box one Node thread was the ceiling (18 Dec 11-15Z: ~2,900
// releases/h, every non-judged crates/PyPI/RubyGems scan took ~22 s wall clock for <1 s of CPU, the queue sat at 3,000
// and dropped releases in every ecosystem). Model calls go back to the main thread, which owns the single GPU queue.
import { parentPort, workerData } from 'node:worker_threads';
import { getHeapStatistics } from 'node:v8';
import { setDefaultResultOrder } from 'node:dns';
import { scanPackage } from '../src/engine/index.js';
import { setPaceFactor } from '../src/engine/registry/http.js';
import { loadExtraIocs } from './iocs-refresh.mjs';
import { panelOpts } from './panel-opts.mjs';
import { useKeepAliveAgent } from './net.mjs';

setDefaultResultOrder('ipv4first');
// Every thread has its own agent: split the per-host socket budget (default 32) across the threads instead of 32 each.
useKeepAliveAgent({ ...process.env, NET_CONNECTIONS_PER_HOST: String(Math.max(4, Math.floor((Number(process.env.NET_CONNECTIONS_PER_HOST) || 32) / (workerData?.threads || 1)))) });
// crates.io asks for ~1 API request/s per client: with N threads each one keeps 1 per N seconds.
setPaceFactor(workerData?.threads || 1);
if (workerData?.dataDir) { try { loadExtraIocs(workerData.dataDir); } catch { /* the bundled list still works */ } }

const chats = new Map(); let seq = 0;
const proxyChat = job => {
  const fn = req => new Promise((resolve, reject) => { const id = ++seq; chats.set(id, { resolve, reject }); parentPort.postMessage({ type: 'chat', job, id, req }); });
  fn.markHot = () => parentPort.postMessage({ type: 'hot', job }); // scanPackage: hijack-shaped release, model queue may move it up
  return fn;
};

/** Results cross the thread boundary by structured clone; anything that does not clone (a function) is dropped. */
// This thread's own memory, sent with every result (scan-pool keeps the latest per thread for stats.mem).
const mb = x => Math.round((x || 0) / 1048576);
function memNow() { const h = getHeapStatistics(), m = process.memoryUsage(); return { heapUsed: mb(h.used_heap_size), heapTotal: mb(h.total_heap_size), heapLimit: mb(h.heap_size_limit), external: mb(h.external_memory ?? m.external), arrayBuffers: mb(m.arrayBuffers) }; }
function cloneable(r) { try { structuredClone(r); return r; } catch { return JSON.parse(JSON.stringify(r)); } }

parentPort.on('message', async m => {
  if (m.type === 'chatResult') { const c = chats.get(m.id); if (!c) return; chats.delete(m.id); if (m.error) c.reject(new Error(m.error)); else c.resolve(m.value); return; }
  if (m.type === 'iocs') { try { loadExtraIocs(m.dataDir || workerData?.dataDir); } catch { /* keep what we have */ } return; }
  if (m.type !== 'scan') return;
  const chat = m.hasChat ? proxyChat(m.job) : null;
  const opts = { ...m.opts, now: m.opts.now ? new Date(m.opts.now) : new Date(), chat, ...(chat ? panelOpts(chat) : {}) };
  try { const result = cloneable(await scanPackage(m.args, opts)); parentPort.postMessage({ type: 'done', job: m.job, result, mem: memNow() }); }
  catch (e) { parentPort.postMessage({ type: 'done', job: m.job, error: String(e?.message || e), mem: memNow() }); }
});
