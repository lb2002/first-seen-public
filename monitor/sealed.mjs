// Sealed watch records (18 Dec, Linus: "as many real finds as possible, and never forget the Bitcoin ledger").
// The ledger gate publishes only releases with a fact, a judge and no veto. Everything else the engine warned or blocked
// on is still worth a proof: each one gets a salted commitment in an hourly batch, stamped like the flag batches
// (DigiCert + Sectigo RFC 3161, OpenTimestamps -> Bitcoin). Nothing about it is published. If OSV (or a Hugging Face
// takedown) later confirms the release, its salt is revealed with kind "sealed": proof that First Seen RECORDED it as
// suspicious before the advisory. It was neither flagged nor blocked, and the feed labels it that way.
import { appendFileSync, existsSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { canonicalLine, newSalt, commitment } from './ledger.mjs';

// Hours after the record at which OSV is asked again (then the record stops being checked, after 30 days).
export const CHECK_AFTER_H = [1, 6, 24, 72, 168, 336, 720];

export class Sealed {
  constructor(ledgerDir) {
    this.dir = ledgerDir;
    mkdirSync(join(ledgerDir, 'private'), { recursive: true });
    this.file = join(ledgerDir, 'private', 'sealed.jsonl');
    this.pendingFile = join(ledgerDir, 'private', 'sealed-pending.json');
    this.entries = new Map(); this.pending = []; this.confirmed = [];
    this.load();
  }

  load() {
    if (existsSync(this.file)) for (const l of readFileSync(this.file, 'utf8').split('\n')) {
      if (!l.trim()) continue;
      let e; try { e = JSON.parse(l); } catch { continue; } // a torn last line after a crash
      if (e.t === 'seal') this.entries.set(e.digest, { ...e, checks: 0 });
      else if (e.t === 'batch') for (const d of e.digests) { const x = this.entries.get(d); if (x) x.batch = e.batch; }
      else if (e.t === 'checked') { const x = this.entries.get(e.digest); if (x) x.checks = e.checks; }
      else if (e.t === 'confirmed') { const x = this.entries.get(e.digest); if (x) { x.confirmed = e.confirmed; this.confirmed.push(x); } }
    }
    if (existsSync(this.pendingFile)) for (const d of JSON.parse(readFileSync(this.pendingFile, 'utf8'))) if (this.entries.has(d) && !this.entries.get(d).batch && !this.pending.includes(d)) this.pending.push(d);
    // seals written but never batched (crash between seal and pending save) go into the next batch
    for (const [d, e] of this.entries) if (!e.batch && !this.pending.includes(d)) this.pending.push(d);
    // keep memory small: only what can still be confirmed, plus the confirmed ones for the feed
    const cutoff = Date.now() - 31 * 86400e3;
    for (const [d, e] of this.entries) if (!e.confirmed && Date.parse(e.at) < cutoff) this.entries.delete(d);
  }

  has(eco, name, version) { for (const e of this.entries.values()) if (e.eco === eco && e.name === name && e.version === version) return true; return false; }

  /** Seal one held-back release. Returns the digest (never published until confirmation). */
  seal(eco, name, version, verdict, basis = [], at = new Date().toISOString()) {
    if (!version || this.has(eco, name, version)) return null;
    const line = canonicalLine(eco, name, version, at, `watch:${verdict || 'unknown'}`);
    const salt = newSalt(), digest = commitment(salt, line);
    const e = { t: 'seal', digest, salt, line, eco, name, version, at, verdict: verdict || null, basis };
    appendFileSync(this.file, JSON.stringify(e) + '\n');
    this.entries.set(digest, { ...e, checks: 0 });
    this.pending.push(digest); writeFileSync(this.pendingFile, JSON.stringify(this.pending));
    return digest;
  }

  /** Write pending seals as commitments/<day>/sealed-<time>.txt and stamp it with the ledger's stamper. */
  async flush(stampBatch, now = new Date()) {
    if (!this.pending.length) return null;
    const day = now.toISOString().slice(0, 10), t = now.toISOString().slice(11, 19).replaceAll(':', '');
    const rel = join('commitments', day, `sealed-${t}.txt`), path = join(this.dir, rel);
    mkdirSync(dirname(path), { recursive: true });
    const digests = [...this.pending];
    writeFileSync(path, digests.join('\n') + '\n');
    appendFileSync(this.file, JSON.stringify({ t: 'batch', batch: rel, digests }) + '\n');
    for (const d of digests) { const e = this.entries.get(d); if (e) e.batch = rel; }
    this.pending = []; writeFileSync(this.pendingFile, '[]');
    await stampBatch(path);
    return { rel, n: digests.length };
  }

  /** Stamped, unconfirmed records whose next OSV check is due. */
  due(now = Date.now(), limit = 2000) {
    const out = [];
    for (const e of this.entries.values()) {
      if (e.confirmed || !e.batch || e.checks >= CHECK_AFTER_H.length) continue;
      if (now - Date.parse(e.at) >= CHECK_AFTER_H[e.checks] * 3600e3) out.push(e);
      if (out.length >= limit) break;
    }
    return out;
  }

  checked(e) { e.checks++; appendFileSync(this.file, JSON.stringify({ t: 'checked', digest: e.digest, checks: e.checks }) + '\n'); }

  /** Record a confirmation and reveal the salt (revealed-sealed/<month>.jsonl). */
  confirm(e, confirmed) {
    e.confirmed = confirmed;
    appendFileSync(this.file, JSON.stringify({ t: 'confirmed', digest: e.digest, confirmed }) + '\n');
    const row = { kind: 'sealed', digest: e.digest, salt: e.salt, line: e.line, batch: e.batch, basis: e.basis, osv_ids: confirmed.ids || [], earliest_public: confirmed.published || null, ...(confirmed.publicAt ? { osv_public_at: confirmed.publicAt } : {}), ...(confirmed.source === 'hub_takedown' ? { confirmed_by: 'Hugging Face takedown' } : {}), revealed_at: new Date().toISOString() };
    // own directory: pages and older verify.mjs copies read revealed/*.jsonl as flags
    mkdirSync(join(this.dir, 'revealed-sealed'), { recursive: true });
    appendFileSync(join(this.dir, 'revealed-sealed', `${row.revealed_at.slice(0, 7)}.jsonl`), JSON.stringify(row) + '\n');
    this.confirmed.push(e);
    return row;
  }

  /** Feed rows: only confirmed records, labelled as recorded (not flagged, not blocked). */
  feedRows() {
    return this.confirmed.map(e => ({ kind: 'sealed', ecosystem: e.eco, name: e.name, version: e.version, recorded_at: e.at, verdict: e.verdict, basis: e.basis, osv_ids: e.confirmed.ids || [], earliest_public: e.confirmed.published || null, ...(e.confirmed.publicAt ? { osv_public_at: e.confirmed.publicAt } : {}), ...(e.confirmed.source === 'hub_takedown' ? { confirmed_by: 'Hugging Face takedown' } : {}), commitment: e.digest, batch: e.batch, salt: e.salt, line: e.line }));
  }

  stats() { let open = 0, stamped = 0; for (const e of this.entries.values()) if (!e.confirmed) { open++; if (e.batch) stamped++; } return { open, stamped, pending: this.pending.length, confirmed: this.confirmed.length }; }
}
