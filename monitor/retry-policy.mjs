// How often a failed scan is retried. Before 20 Dec every job got exactly one retry after 60 s, then was dropped
// silently. textmint 1.0.0 (PyPI, MAL-2026-22109) was seen 20:12Z on 19 Dec, hit two 60 s archive-download timeouts on
// files.pythonhosted.org and was never judged; OSV listed it 3 h later. New packages and hot releases are where the
// malware is, so they get three retries spread over ~26 min (a mirror or uplink blip rarely lasts that long); updates
// keep the single retry so ~900 failures/h on updates never flood the queue.
// Exception (20 Dec 06:39-08:10Z): npm serves the version in the packument 1-2 min before the tarball. Of 146 npm releases
// with a tarball 404 after the restart, 115 updates/static jobs were never scanned (last 404 median 77 s, max 115 s after
// publish; one retry at 60 s came too early). A 404 is "not there yet", not a heavy release, so updates get a second try
// after 5 min for it.
export const NEW_DELAYS = [60e3, 5 * 60e3, 20 * 60e3];
export const UPDATE_DELAYS = [60e3];
export const UPDATE_404_DELAYS = [60e3, 5 * 60e3];
export const isNotYetThere = why => /HTTP 404/i.test(String(why ?? ''));
// returns the delay in ms before the next try, or null once the job has used its retries
export function retryDelay(job, why) {
  const delays = job.prio === 0 || job.hot ? NEW_DELAYS : isNotYetThere(why) ? UPDATE_404_DELAYS : UPDATE_DELAYS;
  const n = job.retries || 0;
  return n < delays.length ? delays[n] : null;
}
