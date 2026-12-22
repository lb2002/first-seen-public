// Requeue: judge a release again through the running monitor's normal path (queue -> judgeOne -> gate -> ledger).
// A release is marked seen when queued, so no feed ever brings it back; after a gate fix (19 Dec: #226 for Baileys
// auto-follow forks) the already-sealed live cases need another look. `node monitor.mjs --requeue npm:name@1.2.3` appends
// a line to DATA/requeue.jsonl; the running monitor takes the file within a minute (atomic rename, so no line is read
// twice) and puts the releases at the front of the queue. Nothing else in the running monitor's state is touched.
import { appendFileSync, existsSync, readFileSync, renameSync, rmSync } from 'node:fs';

const ECOS = new Set(['npm', 'pypi', 'crates', 'rubygems', 'openvsx', 'huggingface']);
/** 'npm:@scope/name@1.2.3' -> { eco, name, version } or null. */
export function parseKey(key) {
  const m = /^([a-z]+):(.+)@([^@/\s]+)$/.exec(String(key || '').trim());
  if (!m || !ECOS.has(m[1]) || !m[2] || m[2].startsWith('@') && !m[2].includes('/')) return null;
  return { eco: m[1], name: m[2], version: m[3] };
}
export function addRequeue(path, key, why = '', at = new Date().toISOString()) {
  const r = parseKey(key);
  if (!r) throw new Error(`not eco:name@version: ${key}`);
  appendFileSync(path, JSON.stringify({ ...r, why, at }) + '\n');
  return r;
}
/** Take every pending request (the file is renamed first, so a concurrent --requeue lands in a new file). */
export function takeRequeue(path) {
  if (!existsSync(path)) return [];
  const taking = `${path}.taking-${process.pid}-${Date.now()}`;
  try { renameSync(path, taking); } catch { return []; }
  const out = [], keys = new Set();
  for (const line of readFileSync(taking, 'utf8').split('\n')) {
    if (!line.trim()) continue;
    let r; try { r = JSON.parse(line); } catch { continue; }
    const k = parseKey(`${r.eco}:${r.name}@${r.version}`);
    if (!k) continue;
    const id = `${k.eco}:${k.name}@${k.version}`;
    if (!keys.has(id)) { keys.add(id); out.push({ ...k, why: r.why || '' }); }
  }
  rmSync(taking, { force: true });
  return out;
}
