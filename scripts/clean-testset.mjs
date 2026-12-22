// The Gatekeeper ledger listed every version of a flagged package, but the OSV/GHSA records name only the versions
// that carried malware. Keep only versions OSV lists as affected (or all, if OSV says every version is affected).
//   NODE_USE_ENV_PROXY=1 node scripts/clean-testset.mjs
import fs from 'node:fs';
const ts = JSON.parse(fs.readFileSync('test/testset.json'));
async function osvAffected(name) {
  const r = await fetch('https://api.osv.dev/v1/query', { method: 'POST', body: JSON.stringify({ package: { name, ecosystem: 'npm' } }) });
  if (!r.ok) return null;
  const vulns = ((await r.json()).vulns || []).filter(v => v.id.startsWith('MAL-') || /malicious|embedded malicious/i.test(v.summary || ''));
  const aff = vulns.flatMap(v => (v.affected || []).filter(a => a.package?.name === name));
  if (!aff.length) return null;
  const all = aff.some(a => (a.ranges || []).some(r => r.events?.some(e => e.introduced === '0') && !r.events.some(e => e.fixed || e.last_affected)) && !(a.versions || []).length);
  return { all, versions: new Set(aff.flatMap(a => a.versions || [])) };
}
const names = [...new Set(ts.malicious.map(m => m.name))], info = new Map();
for (let i = 0; i < names.length; i += 8) await Promise.all(names.slice(i, i + 8).map(async n => info.set(n, await osvAffected(n).catch(() => null))));
const keep = [], dropped = [], unknown = [];
for (const m of ts.malicious) {
  const a = info.get(m.name);
  if (!a) { unknown.push(`${m.name}@${m.version}`); continue; }
  if (a.all || a.versions.has(m.version)) keep.push(m); else dropped.push(`${m.name}@${m.version}`);
}
fs.writeFileSync('test/testset-clean.json', JSON.stringify({ ...ts, malicious: keep, droppedNotAffected: dropped, droppedNoOsv: unknown }, null, 1));
console.log(`kept ${keep.length} versions of ${new Set(keep.map(m => m.name)).size} packages; dropped ${dropped.length} not listed as affected, ${unknown.length} without an OSV record`);
