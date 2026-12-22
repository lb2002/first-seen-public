#!/usr/bin/env node
// Builds src/engine/data/known-iocs.json: network indicators (hosts, IPs, URLs on shared platforms) that OSV
// malicious-package advisories (MAL-*) list under database_specific.iocs. Campaigns reuse their infrastructure across
// re-uploads (tronix: the same three mockapi.io projects in 68 PyPI packages), so a new package that talks to a host
// from an earlier advisory is a hard fact before any model looks at it.
//   node scripts/build-iocs.mjs [--zips <dir with npm.zip PyPI.zip ...>] [--before <ISO date>] [--out file]
// (zips else downloaded from storage.googleapis.com; --before keeps advisories published earlier, for time-split checks)
import { writeFileSync, readFileSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { unzipSync, strFromU8 } from 'fflate';
import { iocsFromAdvisory, compactIocs } from '../src/engine/triage/iocs.js';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const ECOS = ['npm', 'PyPI', 'crates.io', 'RubyGems'];
const zipsAt = process.argv.includes('--zips') ? process.argv[process.argv.indexOf('--zips') + 1] : null;
const before = process.argv.includes('--before') ? process.argv[process.argv.indexOf('--before') + 1] : null; // time-split checks
const outPath = process.argv.includes('--out') ? process.argv[process.argv.indexOf('--out') + 1] : join(ROOT, 'src/engine/data/known-iocs.json');
const all = new Map();
for (const eco of ECOS) {
  let buf;
  if (zipsAt && existsSync(join(zipsAt, `${eco}.zip`))) buf = readFileSync(join(zipsAt, `${eco}.zip`));
  else { const r = await fetch(`https://storage.googleapis.com/osv-vulnerabilities/${eco}/all.zip`); if (!r.ok) throw new Error(`${eco}: HTTP ${r.status}`); buf = Buffer.from(await r.arrayBuffer()); }
  const files = unzipSync(new Uint8Array(buf), { filter: f => f.name.startsWith('MAL-') });
  let n = 0;
  for (const [name, data] of Object.entries(files)) {
    const adv = JSON.parse(strFromU8(data));
    if (adv.withdrawn || (before && !(adv.published < before))) continue;
    for (const [kind, value] of iocsFromAdvisory(adv)) { const k = `${kind}\t${value}`; if (!all.has(k)) all.set(k, adv.id); n++; }
  }
  console.error(`${eco}: ${Object.keys(files).length} MAL advisories, ${n} indicators`);
}
const out = compactIocs(all, new Date().toISOString());
writeFileSync(outPath, JSON.stringify(out) + '\n');
console.error(`hosts ${Object.keys(out.hosts).length}, ips ${Object.keys(out.ips).length}, urls ${Object.keys(out.urls).length}`);
