// Campaign siblings: malware campaigns re-upload under near-identical names (tronspec after trondec, tronsev ...;
// pyhrev99 -> pyhrev100 -> pyhrev101). A NEW package whose name is one or two edits from a known malicious name
// (OpenSSF malicious-packages, plus our own recent flags) always goes to the judge. Routing only: the verdict is the model's.
import { readFileSync, existsSync, writeFileSync, mkdirSync } from 'node:fs';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
const run = promisify(execFile);
import { join } from 'node:path';

export const normName = (eco, n) => eco === 'pypi' ? n.toLowerCase().replace(/[-_.]+/g, '-') : n.toLowerCase();

export function lev(a, b, max) {
  if (Math.abs(a.length - b.length) > max) return max + 1;
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i]; let rowMin = i;
    for (let j = 1; j <= b.length; j++) { cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1)); rowMin = Math.min(rowMin, cur[j]); }
    if (rowMin > max) return max + 1;
    prev = cur;
  }
  return prev[b.length];
}

export class NameIndex {
  constructor() { this.by = new Map(); this.size = 0; }
  add(eco, name) {
    const x = normName(eco, name), k = `${eco}:${x.slice(0, 3)}`;
    if (!this.by.has(k)) this.by.set(k, new Set());
    if (!this.by.get(k).has(x)) { this.by.get(k).add(x); this.size++; }
  }
  /** Closest known malicious name (not the same name) within 1 edit (6-7 chars) or 2 edits (8+), same first 3 chars. */
  neighbor(eco, name) {
    const x = normName(eco, name), max = x.length >= 8 ? 2 : x.length >= 6 ? 1 : 0;
    if (x.length < 6) return null;
    // Numbered campaigns (pyhrev99 -> pyhrev200, lambfetchx548811 -> lambfetchx550961): same stem, other number.
    const stem = n => n.replace(/[\d._-]+$/, ''), sx = stem(x), numbered = sx.length >= 5 && sx !== x;
    for (const y of this.by.get(`${eco}:${x.slice(0, 3)}`) || []) if (y !== x && (lev(x, y, max) <= max || (numbered && stem(y) === sx && y !== sx))) return y;
    return null;
  }
}

/** Refresh <dir>/malicious-names-<eco>.txt from github.com/ossf/malicious-packages (names only, blobless clone). */
export async function refreshNames(dir, ecos = ['npm', 'pypi']) {
  const repo = join(dir, 'malicious-packages');
  if (!existsSync(join(repo, '.git'))) { mkdirSync(dir, { recursive: true }); await run('git', ['clone', '-q', '--filter=blob:none', '--no-checkout', '--depth', '1', 'https://github.com/ossf/malicious-packages', repo], { timeout: 600e3 }); }
  else await run('git', ['-C', repo, 'fetch', '-q', '--depth', '1', 'origin', 'HEAD'], { timeout: 600e3 });
  const ref = existsSync(join(repo, '.git', 'FETCH_HEAD')) ? 'FETCH_HEAD' : 'HEAD';
  for (const eco of ecos) {
    const { stdout: out } = await run('git', ['-C', repo, 'ls-tree', '-r', '--name-only', ref, `osv/malicious/${eco}`], { maxBuffer: 256e6, timeout: 120e3 });
    const names = [...new Set(out.split('\n').map(l => l.split('/')[3]).filter(Boolean))];
    writeFileSync(join(dir, `malicious-names-${eco}.txt`), names.join('\n') + '\n');
  }
}

export function loadNames(dir, index = new NameIndex(), ecos = ['npm', 'pypi']) {
  for (const eco of ecos) { const p = join(dir, `malicious-names-${eco}.txt`); if (existsSync(p)) for (const n of readFileSync(p, 'utf8').split('\n')) if (n) index.add(eco, n); }
  return index;
}
