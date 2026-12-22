// Short, groupable reason for a failed scan, written into the scanned row itself. Before 20 Dec the scanned row of a
// failed scan carried no reason (it sat only in errors-*.jsonl, without a key to join on for the static lane), so the
// 8.8 % npm error rows after the 06:39Z restart looked like silent losses.
const RULES = [
  [/HTTP 404/i, 'http_404'],
  [/HTTP 401|HTTP 403/i, 'http_denied'],
  [/HTTP 5\d\d/i, 'http_5xx'],
  [/HTTP 429/i, 'http_429'],
  [/stall|no data for/i, 'stall'],
  [/timeout|timed out|ETIMEDOUT/i, 'timeout'],
  [/terminated|ECONNRESET|socket hang up|aborted/i, 'connection_reset'],
  [/fetch failed|ENOTFOUND|EAI_AGAIN|ECONNREFUSED/i, 'network'],
  [/deferred/i, 'deferred'],
  [/archive|tar|zip|gzip|unexpected end/i, 'archive_unreadable'],
];
export function errReason(msg) {
  const m = String(msg ?? '');
  if (!m) return 'unknown';
  for (const [re, code] of RULES) if (re.test(m)) return `${code}: ${m.slice(0, 100)}`;
  return `other: ${m.slice(0, 100)}`;
}
