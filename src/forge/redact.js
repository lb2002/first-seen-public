// Masks live credentials that malware carries (attacker bot tokens, cloud keys) before a result is stored or shown.
// The token belongs to the attacker, but repeating it in Jira, PR comments or a demo video helps nobody.
const PATTERNS = [
  // no \b at the start: in api.telegram.org/bot<id>:<secret> the id follows 'bot' directly.
  [/(?<![0-9])(\d{8,10}):[A-Za-z0-9_-]{30,40}(?![A-Za-z0-9_-])/g, '$1:<redacted-telegram-token>'],
  [/\b(AKIA|ASIA)[A-Z0-9]{16}\b/g, '$1<redacted-aws-key>'],
  [/\bgh[pousr]_[A-Za-z0-9]{30,}\b/g, '<redacted-github-token>'],
  [/\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g, '<redacted-slack-token>'],
  [/(discord(?:app)?\.com\/api\/webhooks\/\d+\/)[A-Za-z0-9_-]{20,}/g, '$1<redacted>'],
];
export function redactText(s) {
  if (typeof s !== 'string') return s;
  for (const [re, to] of PATTERNS) s = s.replace(re, to);
  return s;
}
/** Deep copy of a JSON-safe value with every string redacted. */
export function redact(v) {
  if (typeof v === 'string') return redactText(v);
  if (Array.isArray(v)) return v.map(redact);
  if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, redact(x)]));
  return v;
}
