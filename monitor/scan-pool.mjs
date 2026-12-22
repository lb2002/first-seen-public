// A small pool of scan threads (scan-worker.mjs) for the monitor. Each thread runs many scans at once (they are mostly
// network waits); the main thread keeps the job queue, the timeouts and the GPU queue, and answers model calls.
// A thread is replaced after `maxJobs` scans: whatever it leaked (tarball buffers, malloc fragmentation from gunzip:
// the box's RSS grew ~40 MiB/min outside the V8 heap on 18 Dec) goes away with it.
import { Worker } from 'node:worker_threads';

export class ScanPool {
  // drainMs: a thread being replaced is ended after this long even if jobs are still in it. Before (19 Dec), a job that never
  // finished (the main thread's job timeout only stops waiting, the scan goes on in the thread) kept its old thread alive
  // forever, with its own V8 heap (SCAN_THREAD_HEAP_MB) and buffers: retired threads piled up and the box RSS kept climbing.
  // 19 Dec 16:35Z: with 100 jobs per thread and a 10 min drain, 5-7 old threads lived at once, each an isolate with its own
  // native memory (malloc arenas, sockets): RSS +21 MiB/min. Now a draining thread ends once only scan work is left in it
  // for drainMs (90 s; a job waiting for the GPU queue on the main thread is not hung), and after maxDrainMs in any case.
  constructor({ threads = 3, maxJobs = 300, drainMs = 90e3, maxDrainMs = 10 * 60e3, script = new URL('./scan-worker.mjs', import.meta.url), workerData = {}, resourceLimits, log = () => {} } = {}) {
    Object.assign(this, { threads, maxJobs, drainMs, maxDrainMs, script, workerData: { ...workerData, threads }, resourceLimits, log });
    this.slots = []; this.draining = new Set(); this.seq = 0; this.stats = { scans: 0, recycled: 0, crashed: 0, drainKilled: 0, drainingNow: 0 };
    for (let i = 0; i < threads; i++) this.slots.push(this.spawn());
  }
  spawn() {
    const w = new Worker(this.script, { workerData: this.workerData, ...(this.resourceLimits ? { resourceLimits: this.resourceLimits } : {}) });
    const slot = { w, inflight: new Map(), done: 0, draining: false };
    w.on('message', m => this.onMessage(slot, m));
    w.on('error', e => this.onExit(slot, `scan thread error: ${e?.message || e}`));
    w.on('exit', code => this.onExit(slot, `scan thread exited (${code})`));
    w.unref();
    return slot;
  }
  onMessage(slot, m) {
    const job = slot.inflight.get(m.job);
    if (m.type === 'chat') {
      if (!job?.chat) { slot.w.postMessage({ type: 'chatResult', id: m.id, error: 'no model for this job' }); return; }
      job.waiting = (job.waiting || 0) + 1;
      Promise.resolve().then(() => job.chat(m.req)).finally(() => { job.waiting--; job.chatDoneAt = Date.now(); }).then(value => slot.w.postMessage({ type: 'chatResult', id: m.id, value }), e => slot.w.postMessage({ type: 'chatResult', id: m.id, error: String(e?.message || e) }));
      return;
    }
    if (m.type === 'hot') { job?.chat?.markHot?.(); return; }
    if (m.type === 'done' && m.mem) slot.mem = m.mem;
    if (m.type !== 'done' || !job) return;
    slot.inflight.delete(m.job); slot.done++; this.stats.scans++;
    if (!slot.inflight.size) slot.w.unref(); // an idle thread must not keep a one-shot run alive
    if (m.error) job.reject(new Error(m.error)); else job.resolve(m.result);
    this.maybeRecycle(slot);
  }
  onExit(slot, why) {
    if (slot.dead) return; slot.dead = true;
    clearInterval(slot.drainTimer); this.draining.delete(slot); this.stats.drainingNow = this.draining.size;
    const i = this.slots.indexOf(slot);
    if (!slot.retired) { this.stats.crashed++; this.log(why); }
    for (const job of slot.inflight.values()) job.reject(new Error(why));
    slot.inflight.clear();
    if (i >= 0 && !this.closed) this.slots[i] = this.spawn();
  }
  maybeRecycle(slot) {
    if (!slot.draining && slot.done >= this.maxJobs) {
      slot.draining = true;
      const i = this.slots.indexOf(slot);
      if (i >= 0) this.slots[i] = this.spawn(); // new jobs go to the fresh thread at once
      this.stats.recycled++;
      this.draining.add(slot); this.stats.drainingNow = this.draining.size;
      const t0 = Date.now(), tick = Math.max(50, Math.min(15e3, this.drainMs / 4));
      slot.drainTimer = setInterval(() => {
        if (slot.retired || slot.dead) { clearInterval(slot.drainTimer); return; }
        const age = Date.now() - t0, gpuWait = [...slot.inflight.values()].some(j => j.waiting > 0 || Date.now() - (j.chatDoneAt || 0) < this.drainMs); // or just got its answer: give it drainMs to finish
        if (age < this.maxDrainMs && (age < this.drainMs || gpuWait)) return;
        clearInterval(slot.drainTimer);
        this.stats.drainKilled++;
        this.log(`scan thread ended after ${Math.round(age / 1000)} s of draining with ${slot.inflight.size} job(s) still in it`);
        for (const job of slot.inflight.values()) job.reject(new Error(`timeout: scan thread retired after ${Math.round(age / 1000)} s of draining`));
        slot.inflight.clear(); slot.retired = true; slot.w.terminate();
      }, tick);
      slot.drainTimer.unref?.();
    }
    if (slot.draining && !slot.inflight.size && !slot.retired) { slot.retired = true; slot.w.terminate(); }
  }
  /** scanPackage(args, opts) in a thread. opts must be cloneable (no functions); chat runs here, on the main thread. */
  scan(args, opts = {}, chat = null) {
    const slot = this.slots.filter(s => !s.draining && !s.dead).sort((a, b) => a.inflight.size - b.inflight.size)[0];
    if (!slot) return Promise.reject(new Error('no scan thread'));
    const id = ++this.seq;
    return new Promise((resolve, reject) => {
      slot.inflight.set(id, { resolve, reject, chat }); slot.w.ref();
      const o = { ...opts, now: opts.now instanceof Date ? opts.now.toISOString() : opts.now };
      try { slot.w.postMessage({ type: 'scan', job: id, args, opts: o, hasChat: !!chat }); }
      catch (e) { slot.inflight.delete(id); reject(e); }
    });
  }
  broadcast(msg) { for (const s of this.slots) if (!s.dead) s.w.postMessage(msg); }
  load() { return this.slots.map(s => s.inflight.size); }
  /** Latest memory each live thread reported (MB): its own V8 heap, external and ArrayBuffer memory. */
  memory() { return [...this.slots, ...this.draining].filter(s => !s.dead).map(s => ({ draining: !!s.draining, jobs: s.done, ...(s.mem || {}) })); }
  async close() { this.closed = true; for (const s of this.draining) clearInterval(s.drainTimer); await Promise.all([...this.slots, ...this.draining].map(s => { s.retired = true; return s.w.terminate(); })); }
}
