import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

// stats.days counts only what this process saw; after a restart (or on the day the counter shipped) rebuild today's and
// yesterday's checked/judged counts from the scanned log, which every scan appends to. Latencies are kept as they are.
export function rebuildDays(days, dataDir, now = new Date()) {
  for (const back of [1, 0]) {
    const day = new Date(now.getTime() - back * 86400e3).toISOString().slice(0, 10), file = join(dataDir, `scanned-${day}.jsonl`);
    if (!existsSync(file)) continue;
    const d = { eco: {}, lat: days[day]?.lat || [], judged: 0, n: 0 };
    for (const line of readFileSync(file, 'utf8').split('\n')) {
      if (!line) continue;
      let row; try { row = JSON.parse(line); } catch { continue; }
      if (!row.k || ['skip', 'noinfo', 'dropped'].includes(row.d)) continue;
      const eco = row.k.slice(0, row.k.indexOf(':'));
      d.eco[eco] = (d.eco[eco] || 0) + 1; d.n++; if (row.j) d.judged++;
    }
    if (d.n > (days[day]?.n || 0)) days[day] = d;
  }
  return days;
}
