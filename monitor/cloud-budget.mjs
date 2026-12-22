// Daily budget for cloud overflow calls (Forge op chat). take() reserves one call and counts it BEFORE the call goes out.
// 22 Dec 00:00Z: the counter was raised inside the call (after GpuLanes.spill() had asked for every waiting job), so at
// the day rollover all 995 waiting jobs passed the check in one tick instead of CLOUD_PER_DAY.
// `rec` is the persisted record (state.stats.cloud: { day, n }), so the count survives a restart.
export function cloudBudget(rec, perDay, now = () => Date.now()) {
  const today = () => new Date(now()).toISOString().slice(0, 10);
  const used = () => { if (rec.day !== today()) { rec.day = today(); rec.n = 0; } return rec; };
  return {
    used,
    take() { const c = used(); if (c.n >= perDay) return false; c.n++; return true; },
  };
}
