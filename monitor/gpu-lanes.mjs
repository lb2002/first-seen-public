// The monitor's model queue over one or more llama-server endpoints ("lanes", e.g. one per GPU). Each lane runs one
// request at a time; the queue is ordered (new packages first, then arrival). A lane that fails `maxFails` calls in a
// row rests for `restMs` and its request goes to another lane once, so a hung or reset card (one card froze the
// box on 16 Dec) costs a few calls, not the judge.
export class GpuLanes {
  constructor(chats, { callMs = 90000, maxFails = 3, restMs = 10 * 60e3, log = () => {}, now = () => Date.now() } = {}) {
    this.lanes = chats.map((chat, i) => ({ i, chat, busy: false, fails: 0, restUntil: 0, calls: 0, runMs: 0, errors: 0 }));
    Object.assign(this, { callMs, maxFails, restMs, log, now });
    this.q = []; this.seq = 0; this.stats = { calls: 0, waitMs: 0, runMs: 0, maxWaitMs: 0, moved: 0 };
    this.overflow = null;
  }
  /** Cloud overflow: a request of priority `prio` that has waited longer than `afterMs` goes to `chat` instead, while
   *  `allow()` says the budget has room. A failed cloud call puts the request back in the local queue (never retried in
   *  the cloud). Checked every `everyMs`. */
  /*  afterByPrio ({prio: ms}) lets several priorities spill, each after its own wait (20 Dec: new packages, prio 0, waited
   *  up to 10 min in bursts while only prio 1 could spill; 13 of 200 cloud calls used that day). */
  //  maxInFlight: at most this many cloud calls at once (22 Dec 00:00Z: 995 waiting jobs spilled in one tick at the day
  //  rollover, 931 failed with 'fetch failed').
  setOverflow({ chat, afterMs = 10 * 60e3, prio = 1, afterByPrio = null, allow = () => true, everyMs = 15000, maxInFlight = 4 }) {
    this.overflow = { chat, afterByPrio: afterByPrio || { [prio]: afterMs }, allow, maxInFlight, inFlight: 0, calls: 0, errors: 0, ms: 0, byPrio: {} };
    const t = setInterval(() => this.spill(), everyMs); t.unref?.(); this.overflow.timer = t;
  }
  spill() {
    const o = this.overflow; if (!o) return 0;
    let n = 0;
    for (let k = 0; k < this.q.length; k++) {
      const it = this.q[k];
      const after = o.afterByPrio[it.prio];
      if (after == null || it.cloudTried || this.now() - it.queuedAt < after) continue;
      if (o.inFlight >= o.maxInFlight) break;
      if (!o.allow()) break; // allow() must reserve the call (count it) before it goes out
      this.q.splice(k--, 1); it.cloudTried = true; n++;
      const started = this.now();
      if (!it.started) { it.started = true; const waited = started - it.queuedAt; it.onStart?.(waited); this.stats.calls++; this.stats.waitMs += waited; this.stats.maxWaitMs = Math.max(this.stats.maxWaitMs, waited); }
      o.calls++; o.inFlight++; o.byPrio[it.prio] = (o.byPrio[it.prio] || 0) + 1;
      Promise.resolve().then(() => o.chat(it.req)).then(v => { o.inFlight--; o.ms += this.now() - started; it.resolve(v); },
        e => {
          o.inFlight--; o.errors++; o.ms += this.now() - started;
          if (it.signal?.aborted) { this.stats.cancelled = (this.stats.cancelled || 0) + 1; it.reject(new Error('cancelled: job ended before its model call')); return; }
          this.log(`cloud overflow failed, back to the local queue: ${String(e?.message || e).slice(0, 120)}`); this.q.push(it); this.pump();
        });
    }
    return n;
  }
  /** `signal`: the job behind the request ended (thread retired, job timeout). A request still in the queue is removed and
   *  rejected; one already running finishes. 22 Dec: requests of dead jobs stayed queued (3,321 waiting, ~100 of 245
   *  calls/h spent on answers nobody read). */
  chat(req, prio = 1, onWait = null, onStart = null, signal = null) {
    return new Promise((resolve, reject) => {
      if (signal?.aborted) { this.stats.cancelled = (this.stats.cancelled || 0) + 1; reject(new Error('cancelled: job ended before its model call')); return; }
      const it = { req, prio, seq: this.seq++, queuedAt: this.now(), resolve, reject, onStart, tried: new Set(), signal };
      signal?.addEventListener?.('abort', () => this.cancel(it), { once: true });
      this.q.push(it); onWait?.(); this.pump();
    });
  }
  cancel(it) {
    const k = this.q.indexOf(it);
    if (k < 0) return false; // running, in the cloud or done: let it finish
    this.q.splice(k, 1); this.stats.cancelled = (this.stats.cancelled || 0) + 1;
    it.reject(new Error('cancelled: job ended before its model call'));
    return true;
  }
  free() { const t = this.now(); return this.lanes.filter(l => !l.busy && l.restUntil <= t); }
  pump() {
    if (!this.q.length) return;
    this.q.sort((a, b) => a.prio - b.prio || a.seq - b.seq);
    for (const lane of this.free()) {
      const k = this.q.findIndex(it => !it.tried.has(lane.i));
      if (k < 0) continue;
      const it = this.q.splice(k, 1)[0];
      this.run(lane, it);
      if (!this.q.length) return;
    }
    // every lane resting: check again when the first one wakes up
    if (!this.lanes.some(l => l.busy) && !this.timer) {
      const wake = Math.min(...this.lanes.map(l => l.restUntil)) - this.now();
      this.timer = setTimeout(() => { this.timer = null; this.pump(); }, Math.max(100, wake)); this.timer.unref?.();
    }
  }
  run(lane, it) {
    lane.busy = true; it.tried.add(lane.i);
    const started = this.now();
    if (!it.started) { it.started = true; const waited = started - it.queuedAt; it.onStart?.(waited); this.stats.calls++; this.stats.waitMs += waited; this.stats.maxWaitMs = Math.max(this.stats.maxWaitMs, waited); }
    let t; const timeout = new Promise((_, rej) => { t = setTimeout(() => rej(new Error(`timeout ${this.callMs} ms: judge call`)), this.callMs); t.unref?.(); });
    Promise.race([Promise.resolve().then(() => lane.chat(it.req)), timeout]).finally(() => clearTimeout(t)).then(v => {
      lane.fails = 0; lane.calls++; it.resolve(v);
    }, e => {
      lane.errors++; lane.fails++;
      if (lane.fails >= this.maxFails) { lane.restUntil = this.now() + this.restMs; lane.fails = 0; this.log(`gpu lane ${lane.i} rests ${Math.round(this.restMs / 60e3)} min after ${this.maxFails} failed calls: ${String(e?.message || e).slice(0, 120)}`); }
      // one more try on a lane that has not had it, if there is one
      if (this.lanes.length > 1 && this.lanes.some(l => !it.tried.has(l.i))) { this.stats.moved++; this.q.unshift(it); }
      else it.reject(e);
    }).finally(() => {
      const ms = this.now() - started; lane.runMs += ms; this.stats.runMs += ms; lane.busy = false; this.pump();
    });
  }
  snapshot() { return { ...this.stats, queued: this.q.length, ...(this.overflow ? { cloud: { calls: this.overflow.calls, errors: this.overflow.errors, ms: this.overflow.ms, byPrio: this.overflow.byPrio, inFlight: this.overflow.inFlight } } : {}), lanes: this.lanes.map(l => ({ calls: l.calls, runMs: l.runMs, errors: l.errors, resting: l.restUntil > this.now() })) }; }
}
