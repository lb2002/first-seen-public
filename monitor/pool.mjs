// Worker-slot bookkeeping for the monitor's job pools (monitor.mjs runPool).
/** A job that starts waiting for the GPU gives its worker slot back (pool.active--), so another worker can triage the
 *  next releases meanwhile. At most `max` jobs are parked per pool (each keeps its unpacked files in memory).
 *  Returns true when the caller should start a replacement worker. */
export function parkJob(pool, job, max) {
  if (job.parked || pool.parked >= max) return false;
  job.parked = true; pool.parked++; pool.active--;
  return true;
}
