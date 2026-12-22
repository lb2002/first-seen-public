// Public proof of "first seen": salted sha256 commitments, batched per hour, each batch stamped in Bitcoin via OpenTimestamps.
// Ported from the Gatekeeper ledger. A commitment names nobody; the salt is revealed only once OSV confirms the package.
import { createHash, randomBytes } from 'node:crypto';
import { appendFileSync, mkdirSync, readFileSync, writeFileSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';

import * as ots from './ots.mjs';
import * as tsa from './tsa.mjs';
export const OTS_CALENDARS = ots.CALENDARS;

export const canonicalLine = (eco, name, version, flaggedAt, verdict) => JSON.stringify({ ecosystem: eco, flagged_at: flaggedAt, package: name, verdict, version });
export const newSalt = () => randomBytes(16).toString('hex');
export const commitment = (salt, line) => createHash('sha256').update(Buffer.concat([Buffer.from(salt, 'hex'), Buffer.from(line)])).digest('hex');
export const verify = (salt, line, digest) => commitment(salt, line) === digest;

/** Pending .ots proof for data, forked to every calendar that answers (at least 2 of 4, else throws with .partial). */
export async function otsStamp(data, calendars = OTS_CALENDARS) { return (await ots.stamp(data, { calendars })).proof; }
export const hasBitcoinAttestation = buf => { try { return ots.attestations(ots.parse(buf).ts).some(a => a.type === 'bitcoin'); } catch { return false; } };
/** Upgraded proof, or null while every calendar is still pending. Handles forked (multi-calendar) proofs. */
export async function otsUpgrade(proof, fetchImpl = fetch) { return (await ots.upgrade(proof, { fetchImpl })).proof; }

export class Ledger {
  constructor(dir) { this.dir = dir; this.pending = []; mkdirSync(join(dir, 'commitments'), { recursive: true }); mkdirSync(join(dir, 'private'), { recursive: true }); mkdirSync(join(dir, 'revealed'), { recursive: true }); if (!existsSync(join(dir, '.gitignore'))) writeFileSync(join(dir, '.gitignore'), 'private/\n'); }

  /** Commit to a flag now; returns the public digest. The salt and line stay in private/ until reveal. */
  commit(eco, name, version, verdict, at = new Date().toISOString()) {
    const line = canonicalLine(eco, name, version, at, verdict);
    const salt = newSalt();
    const digest = commitment(salt, line);
    appendFileSync(join(this.dir, 'private', 'salts.jsonl'), JSON.stringify({ digest, salt, line }) + '\n');
    this.pending.push(digest); this.savePending();
    return { digest, line, at };
  }

  /** Write the pending digests as one batch file and stamp it in Bitcoin. Returns the batch path or null. */
  async flush(now = new Date()) {
    if (!this.pending.length) return null;
    const day = now.toISOString().slice(0, 10), stamp = now.toISOString().slice(11, 19).replaceAll(':', '');
    const rel = join('commitments', day, `${stamp}.txt`);
    const path = join(this.dir, rel);
    mkdirSync(dirname(path), { recursive: true });
    const text = this.pending.join('\n') + '\n';
    writeFileSync(path, text);
    this.pending = []; this.savePending();
    await this.stampBatch(path);
    return rel;
  }

  // Pending commitments live on disk until their batch file exists, so a crash between flag and batch loses nothing.
  savePending() { writeFileSync(join(this.dir, 'private', 'pending.json'), JSON.stringify(this.pending)); }
  loadPending() { const p = join(this.dir, 'private', 'pending.json'); if (existsSync(p)) for (const d of JSON.parse(readFileSync(p, 'utf8'))) if (!this.pending.includes(d)) this.pending.push(d); return this.pending.length; }

  /** RFC 3161 tokens for a batch that has none yet (retried by the hourly pass while the batch is under 2 h old). */
  async stampTsa(path) {
    if (existsSync(path + '.digicert.tsr') || existsSync(path + '.sectigo.tsr')) return true;
    try { const t = await tsa.timestamp(readFileSync(path)); for (const [n, b] of Object.entries(t.tokens)) writeFileSync(`${path}.${n}.tsr`, b); if (t.errors.length) console.error('[ledger] TSA:', t.errors.join('; ')); return Object.keys(t.tokens).length > 0; }
    catch (e) { console.error('[ledger] TSA failed:', e.message); return false; }
  }

  /** Stamp one batch file on all calendars. A failed or single-calendar stamp is retried by restampMissing(). */
  async stampBatch(path) {
    // Signed RFC 3161 tokens first (seconds-precise, two authorities), then OpenTimestamps (trustless, block-precise).
    await this.stampTsa(path);
    try { writeFileSync(path + '.ots', await otsStamp(readFileSync(path))); return true; }
    catch (e) { if (e.partial && !existsSync(path + '.ots')) writeFileSync(path + '.ots', e.partial); console.error('[ledger] OTS stamp incomplete, will retry:', e.message); return false; }
  }

  salts() {
    const p = join(this.dir, 'private', 'salts.jsonl');
    return existsSync(p) ? readFileSync(p, 'utf8').trim().split('\n').filter(Boolean).map(l => JSON.parse(l)) : [];
  }

  /** After OSV confirms: publish salt + line so anyone can recompute the digest and check its Bitcoin timestamp. */
  reveal(digest, extra) {
    const s = this.salts().find(x => x.digest === digest);
    if (!s) return null;
    const row = { ...s, ...extra, revealed_at: new Date().toISOString() };
    appendFileSync(join(this.dir, 'revealed', `${row.revealed_at.slice(0, 7)}.jsonl`), JSON.stringify(row) + '\n');
    return row;
  }
}
