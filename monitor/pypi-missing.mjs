// PyPI announced a release, but its project JSON answered 404 on our fetch. Two causes look the same: the CDN still
// serves a stale 404 for a brand-new name, or PyPI already removed the package (malware is often gone in minutes).
// Before 18 Dec 2026 both were dropped without a trace (auto-edit-video, azlin: in OSV, nowhere in our logs).
// 19 Dec health check: with 2 quick retries (~40 s) 88 releases in 4 h were written off as 'gone' although most were
// live a minute later (pdf-to-boxes 0.1.0: uploaded 08:50:31, 'gone' 08:51, 200 at 08:55). So: keep retrying with
// backoff (30 s, 60 s, 2 min, 4 min, then every 5 min) for MISSING_WINDOW_MS after the first 404, then log it as gone.
export const MISSING_WINDOW_MS = Number(process.env.PYPI_MISSING_WINDOW_MS) || 20 * 60e3;
const backoff = n => Math.min(30e3 * 2 ** (n - 1), 5 * 60e3);

/** Decide what to do with a 404 for `name`. `prev` is its earlier retry entry (if any). Mutates `retry` (state.pypiRetry). */
export function onPypiMissing(retry, name, versions, prev, nowMs = Date.now()) {
  const firstAt = prev?.firstAt ?? nowMs, n = (prev?.tries || 0) + 1;
  if (nowMs - firstAt < MISSING_WINDOW_MS) { retry[name] = { versions, tries: n, missing: true, firstAt, nextAt: nowMs + backoff(n) }; return 'retry'; }
  return 'gone';
}

/** Retry entries whose next attempt is not due yet: carried over untouched (not fetched this cycle). */
export function notDue(entry, nowMs = Date.now()) { return !!(entry?.missing && entry.nextAt && entry.nextAt > nowMs); }
