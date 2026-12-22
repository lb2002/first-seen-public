// Known-malware lookup (OSV MAL-* advisories). "Known" findings are labelled as such; "first seen" means OSV had nothing yet.
import { setFetch } from './http.js';
let impl = globalThis.fetch?.bind(globalThis);
export function setOsvFetch(f) { impl = f; }
export const OSV = 'https://api.osv.dev/v1/query';

// OSV ecosystem names. Open VSX has no OSV ecosystem, so there is nothing to look up there.
export const OSV_ECOSYSTEM = { npm: 'npm', pypi: 'PyPI', crates: 'crates.io', rubygems: 'RubyGems' };

export async function knownMalicious(ecosystem, name, version) {
  const eco = OSV_ECOSYSTEM[ecosystem] || (ecosystem === 'openvsx' || ecosystem === 'huggingface' ? null : 'npm');
  if (!eco) return null;
  try {
    const r = await impl(OSV, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ package: { name, ecosystem: eco }, version }) });
    if (!r.ok) return null;
    const body = await r.json();
    // MAL-* (OpenSSF) plus RustSec's malware notices ("... was removed from crates.io for malicious code"):
    // crates.io malware gets a RUSTSEC id, not a MAL id. RustSec dates are day-only (published shows 12:00:00Z).
    const mal = v => v.id.startsWith('MAL-') || (v.id.startsWith('RUSTSEC-') && /malicious/i.test(v.summary || ''));
    return (body.vulns || []).filter(mal).map(v => ({ id: v.id, published: v.published, summary: v.summary || '', ...(v.id.startsWith('RUSTSEC-') ? { dateOnly: true } : {}) }));
  } catch { return null; }
}
