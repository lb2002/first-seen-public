// Independent check of a First Seen "we flagged it first" claim. Talks only to GitHub (ledger files, if not run inside a
// clone), two Bitcoin block explorers, and OSV. Built into one dependency-free file by scripts/build-verify.mjs.
//   node verify.mjs pyhrev99            one package (all revealed versions)
//   node verify.mjs --all               every revealed finding
//   node verify.mjs --batches           status of every batch proof (Bitcoin / pending)
import { createHash } from 'node:crypto';
import { readFileSync, existsSync, readdirSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { writeFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parse, attestations, verify } from './ots.mjs';
import { inspect } from './tsa.mjs';

const RAW = 'https://raw.githubusercontent.com/lb2002/first-seen-ledger/main/';
const local = existsSync('commitments') && existsSync('revealed');
const get = async (rel, bin) => {
  if (local) return existsSync(rel) ? (bin ? readFileSync(rel) : readFileSync(rel, 'utf8')) : null;
  const r = await fetch(RAW + rel, { headers: { 'User-Agent': 'first-seen-verify' } });
  if (r.status === 404) return null;
  if (!r.ok) throw new Error(`GitHub ${r.status} for ${rel}`);
  return bin ? Buffer.from(await r.arrayBuffer()) : r.text();
};
const sha256 = x => createHash('sha256').update(x).digest();
const hrs = (a, b) => ((Date.parse(b) - Date.parse(a)) / 3600e3).toFixed(2);
const ok = (b, s) => `${b ? 'OK  ' : 'FAIL'} ${s}`;

function opensslVerify(data, tsr) {
  try {
    const d = mkdtempSync(join(tmpdir(), 'fsv-'));
    writeFileSync(join(d, 'b'), data); writeFileSync(join(d, 't'), tsr);
    const ca = ['/etc/ssl/certs/ca-certificates.crt', '/etc/pki/tls/certs/ca-bundle.crt', '/etc/ssl/cert.pem'].find(existsSync);
    if (!ca) return 'not checked (no CA bundle found)';
    execFileSync('openssl', ['ts', '-verify', '-data', join(d, 'b'), '-in', join(d, 't'), '-CAfile', ca], { stdio: 'pipe' });
    return 'signature verified by openssl';
  } catch (e) { return e.code === 'ENOENT' ? 'signature not checked (openssl not installed)' : `signature check FAILED: ${String(e.stdout || '').trim().split('\n').pop() || String(e.stderr || e.message).trim().split('\n').pop()}`; }
}

// RustSec (and some other sources) publish a date only; OSV turns it into T12:00:00Z. For a lead claim we then
// compare against the start of that day, so a same-day timestamp never counts as "ahead".
const dateOnly = (id, t) => /^RUSTSEC-/.test(id) || /T(00|12):00:00(\.0+)?Z$/.test(t || '');
// Advisory time: OSV's "published" is the earliest detection among the merged sources. api.osv.dev replicas can
// briefly serve an older copy (seen 18 Dec: 20:06Z on one replica, 18:30Z on another), so every source is read and the
// EARLIEST time wins: three API reads plus the record in github.com/ossf/malicious-packages, which OSV imports.
// import_time of the origins = when the advisory became visible in OSV.
const GH_ECO = { npm: 'npm', pypi: 'pypi', crates: 'crates-io', rubygems: 'rubygems', nuget: 'nuget', go: 'go' };
async function osvPublished(ids, line) {
  let first = null, coarse = false, reached = false, publicAt = null;
  for (const id of ids || []) {
    const copies = [];
    for (let k = 1; k <= 3; k++) { try { const r = await fetch(`https://api.osv.dev/v1/vulns/${id}`); if (r.ok) copies.push(await r.json()); } catch {} }
    if (id.startsWith('MAL-') && line && GH_ECO[line.ecosystem]) {
      try { const r = await fetch(`https://raw.githubusercontent.com/ossf/malicious-packages/main/osv/malicious/${GH_ECO[line.ecosystem]}/${line.package}/${id}.json`); if (r.ok) copies.push(await r.json()); } catch {}
    }
    // OSV's GCS export carries the same record (incl. malicious-packages-origins with import_time).
    const gcsEco = { npm: 'npm', pypi: 'PyPI', crates: 'crates.io', rubygems: 'RubyGems', nuget: 'NuGet', go: 'Go' }[line?.ecosystem];
    if (gcsEco) { try { const r = await fetch(`https://osv-vulnerabilities.storage.googleapis.com/${encodeURIComponent(gcsEco)}/${id}.json`); if (r.ok) copies.push(await r.json()); } catch {} }
    if (!copies.length) continue;
    reached = true;
    const allOrig = copies.flatMap(j => j.database_specific?.['malicious-packages-origins'] || []);
    // Only the origins that list this version: an advisory that later grows to a new release must not date that
    // release back to its first import (bip39-utils 1.0.1, 18 Dec). Origins without a versions list count for all.
    const orig = line?.version ? allOrig.filter(o => !Array.isArray(o.versions) || o.versions.includes(line.version)) : allOrig;
    const versionOwnTime = orig.some(o => o.modified_time) && orig.length < allOrig.length;
    const c = dateOnly(id, copies[0].published);
    let t = [...(versionOwnTime ? [] : copies.map(j => j.published)), ...orig.map(o => o.modified_time)].filter(Boolean).sort((a, b) => Date.parse(a) - Date.parse(b))[0];
    const imp = orig.map(o => o.import_time).filter(Boolean).sort((a, b) => Date.parse(a) - Date.parse(b))[0];
    if (imp && (!publicAt || Date.parse(imp) < Date.parse(publicAt))) publicAt = imp;
    if (c) t = t.slice(0, 10) + 'T00:00:00Z';
    if (!first || t < first) { first = t; coarse = c; }
  }
  return reached ? { t: first, coarse, publicAt } : null;
}

async function batchFor(digest) {
  // Batches are listed in proofs.json; fall back to the feed's batch field.
  const proofs = JSON.parse((await get('proofs.json')) || '{"batches":[]}').batches.map(b => b.batch);
  const feed = JSON.parse((await get('feed.json')) || '{}');
  const hint = [...(feed.revealed || []), ...(feed.sealed_revealed || []), ...(feed.flags || [])].find(f => f.commitment === digest)?.batch;
  // Inside a clone, also scan every batch file, so a batch newer than the last hourly proofs.json is found too.
  const scanned = local ? readdirSync('commitments').flatMap(d => readdirSync(join('commitments', d)).filter(f => f.endsWith('.txt')).map(f => `commitments/${d}/${f}`)) : [];
  for (const rel of [...new Set([hint, ...proofs, ...scanned].filter(Boolean))]) {
    const text = await get(rel); if (text && text.split('\n').includes(digest)) return { rel, text };
  }
  return null;
}

async function checkBatch(rel, text) {
  const out = { rel };
  const data = Buffer.from(text);
  const proof = await get(rel + '.ots', true);
  if (!proof) out.ots = { ok: false, reason: 'no .ots proof file' };
  else {
    const p = parse(proof);
    out.calendars = [...new Set(attestations(p.ts).filter(a => a.type === 'pending').map(a => new URL(a.uri).host))];
    out.ots = await verify(proof, data);
  }
  out.tsa = {};
  for (const n of ['digicert', 'sectigo']) {
    const t = await get(`${rel}.${n}.tsr`, true); if (!t) continue;
    const i = inspect(t, sha256(data));
    out.tsa[n] = { time: i.genTime, matches: i.matches, sig: opensslVerify(data, t) };
  }
  return out;
}

async function findings(filter) {
  const rows = [];
  if (local) { for (const m of readdirSync('revealed').filter(f => f.endsWith('.jsonl'))) for (const l of readFileSync(join('revealed', m), 'utf8').split('\n')) if (l.trim()) rows.push(JSON.parse(l)); }
  if (local && existsSync('revealed-sealed')) for (const m of readdirSync('revealed-sealed').filter(f => f.endsWith('.jsonl'))) for (const l of readFileSync(join('revealed-sealed', m), 'utf8').split('\n')) if (l.trim()) rows.push({ kind: 'sealed', ...JSON.parse(l) });
  const feed = JSON.parse((await get('feed.json')) || '{}');
  if (!local) for (const r of feed.revealed || []) rows.push({ digest: r.commitment, salt: r.salt, line: r.line, osv_ids: r.osv_ids, earliest_public: r.earliest_public, confirmed_by: r.confirmed_by, hub_disabled_seen_at: r.hub_disabled_seen_at });
  // Held back by the gate (neither flagged nor blocked), sealed record confirmed later: proves we recorded it, labelled as such.
  if (!local) for (const r of feed.sealed_revealed || []) rows.push({ kind: 'sealed', digest: r.commitment, salt: r.salt, line: r.line, osv_ids: r.osv_ids, earliest_public: r.earliest_public, osv_public_at: r.osv_public_at, confirmed_by: r.confirmed_by });
  // Reported by us (public OpenSSF PR) but not yet in OSV: shown with its proof, no lead yet.
  for (const r of feed.reported || []) if (!rows.some(x => x.digest === r.commitment)) rows.push({ digest: r.commitment, salt: r.salt, line: r.line, osv_ids: [], reported: r.report_url, reported_at: r.reported_at });
  const want = l => !filter || l.package === filter || `${l.ecosystem}:${l.package}` === filter || `${l.package}@${l.version}` === filter;
  return rows.filter(r => r.salt && r.line && want(JSON.parse(r.line)));
}

async function main() {
  const arg = process.argv[2];
  if (!arg || arg === '--help' || arg === '-h') { console.log('usage: node verify.mjs <package | eco:package | package@version> | --all | --batches\nChecks First Seen ledger proofs against Bitcoin (two explorers), RFC 3161 tokens (DigiCert, Sectigo) and OSV, without trusting First Seen.'); process.exit(arg ? 0 : 1); }
  if (arg.startsWith('-') && !['--all', '--batches'].includes(arg)) { console.log(`unknown option ${arg}; try --help`); process.exit(1); }
  if (arg === '--batches') {
    const p = JSON.parse((await get('proofs.json')) || 'null');
    if (!p) { console.log('proofs.json not published yet'); process.exit(1); }
    for (const b of p.batches) console.log(`${b.batch}  ${b.status.padEnd(18)} ${b.bitcoin?.verified ? `block ${b.bitcoin.height} @ ${b.bitcoin.block_time}` : ''} ${b.tsa ? 'TSA ' + Object.values(b.tsa).join(' ') : ''}`);
    console.log(JSON.stringify(p.summary));
    return;
  }
  const rows = await findings(arg === '--all' ? null : arg);
  if (!rows.length) { console.log(`No revealed finding for "${arg}". Open (unconfirmed) flags stay hashed until OSV confirms them.`); process.exit(1); }
  let failures = 0;
  for (const r of rows) {
    const line = JSON.parse(r.line);
    const isSealed = r.kind === 'sealed' || String(line.verdict).startsWith('watch:');
    console.log(`\n== ${line.ecosystem}:${line.package}@${line.version}  ${isSealed ? 'recorded_at' : 'flagged_at'} ${line.flagged_at} (our clock, not proof)${isSealed ? '\n     SEALED RECORD: the gate held this release back; it was neither flagged nor blocked. The proof shows we recorded it as suspicious.' : ''}`);
    const c = sha256(Buffer.concat([Buffer.from(r.salt, 'hex'), Buffer.from(r.line)])).toString('hex');
    console.log(ok(c === r.digest, `commitment sha256(salt || line) = ${c.slice(0, 16)}...`));
    const b = c === r.digest && await batchFor(c);
    if (!b) { console.log('FAIL commitment is not in any published batch (it was never stamped: flags from a monitor restart before 17 Dec were lost)'); failures++; continue; }
    console.log(`OK   commitment is line ${b.text.split('\n').indexOf(c) + 1} of ${b.rel}`);
    const row = JSON.parse((await get('proofs.json')) || '{"batches":[]}').batches.find(x => x.batch === b.rel);
    if (row?.restamped_at) console.log(`NOTE this batch got no proof when it was written; it was stamped late, at ${row.restamped_at}`);
    const v = await checkBatch(b.rel, b.text);
    const proven = [];
    if (v.ots.ok) { console.log(`OK   Bitcoin: block ${v.ots.height} (${v.ots.blockHash.slice(0, 16)}...) mined ${v.ots.time}, merkle root confirmed by ${v.ots.explorers.filter(e => e.match).map(e => new URL(e.api).host).join(' + ')}${v.ots.partial ? ' (the other explorer was unreachable: run again for a two-explorer check)' : ''}`); proven.push(['Bitcoin block', v.ots.time]); }
    else console.log(`${/pending|unreachable/.test(v.ots.reason) ? 'WAIT' : 'FAIL'} Bitcoin: ${v.ots.reason}${v.calendars?.length ? ` (stamped at ${v.calendars.join(', ')})` : ''}`);
    for (const [n, t] of Object.entries(v.tsa)) { console.log(`${t.matches ? 'OK  ' : 'FAIL'} RFC 3161 ${n}: ${t.time}, ${t.sig}`); if (t.matches && !/FAILED/.test(t.sig)) proven.push([`${n} TSA`, t.time]); }
    if (r.confirmed_by && !(r.osv_ids || []).length) {
      // Hugging Face: no advisory database; the Hub disabling the repo is the confirmation and carries no lead time
      console.log(`     confirmed by ${r.confirmed_by}${r.hub_disabled_seen_at ? ` (monitor saw the repo disabled at ${r.hub_disabled_seen_at})` : ''}; no advisory, so no lead is claimed`);
      for (const [what, t] of proven) console.log(`OK   ${what} proves the ${isSealed ? "record" : "flag"} existed at ${t}`);
      if (!proven.length) failures++;
      continue;
    }
    if (r.reported && !(r.osv_ids || []).length) {
      console.log(`     not in OSV yet; our public report ${r.reported}${r.reported_at ? ` filed ${r.reported_at}` : ''}`);
      for (const [what, t] of proven) console.log(`OK   ${what} proves the ${isSealed ? "record" : "flag"} existed at ${t}; the lead is measured once an advisory appears`);
      if (!proven.length) failures++;
      continue;
    }
    const o = await osvPublished(r.osv_ids, line);
    // Never later than the ledger's copy (OSV replicas can briefly serve an older, later "published").
    const pub = [o?.t, o?.coarse ? null : r.earliest_public].filter(Boolean).sort((a, b) => Date.parse(a) - Date.parse(b))[0];
    // PRIMARY lead: vs the moment the advisory became public in OSV (earliest import_time of its sources, live, or the
    // feed's osv_public_at). SECONDARY: vs OSV's "published", which OSV dates back to the earliest detection
    // (for the pyhrev entries: OpenSSF's automated package analysis).
    const pa = o?.coarse ? null : (o?.publicAt || r.osv_public_at); // live per-version time first, the ledger copy only as fallback
    const pubMain = pa && pub ? new Date(Math.max(Date.parse(pa), Date.parse(pub))).toISOString().replace(/\.\d+Z$/, 'Z') : pub;
    const mins = (t, ref) => Math.floor((Date.parse(ref) - Date.parse(t)) / 6e4);
    const dur = m => m >= 60 ? `${(m / 60).toFixed(1)} h` : `${m} min`;
    if (pub) {
      console.log(`     OSV ${(r.osv_ids || []).join(', ')}${pa ? ` public in OSV ${pubMain} (import time of its first source)` : ''}; published ${o?.coarse ? pub.slice(0, 10) + ' (date only, counted from 00:00 UTC)' : pub + ' (OSV dates it back to the earliest detection)'} ${o ? '(live from api.osv.dev, OSV GCS and ossf/malicious-packages, earliest wins)' : '(OSV unreachable: value copied from the ledger)'}`);
      for (const [what, t] of proven) {
        const m = mins(t, pubMain);
        if (m > 0) {
          console.log(`AHEAD ${what} proves the ${isSealed ? "record" : "flag"} existed ${dur(m)} before the ${pa ? 'public OSV advisory' : 'OSV advisory'}${o?.coarse ? ' (before the advisory date began)' : ''}`);
          if (pa) { const a2 = mins(t, pub); console.log(`      vs OpenSSF's automated analysis (OSV published): ${a2 > 0 ? dur(a2) + ' ahead' : a2 < 0 ? dur(-a2) + ' after it (no lead over the analysis)' : 'about the same time'}`); }
        } else console.log(o?.coarse ? `LATER ${what} time is on or after the advisory date (proves existence, not the lead)` : `LATER ${what} time is ${dur(-m)} after the ${pa ? 'public ' : ''}OSV advisory (proves existence, not the lead)`);
      }
    }
    if (!proven.length) failures++;
  }
  console.log(`\n${rows.length} finding(s), ${rows.length - failures} with an independent time proof.`);
}
main().catch(e => { console.error(e.message); process.exit(2); });
