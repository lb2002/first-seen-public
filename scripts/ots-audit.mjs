// Audit (and optionally upgrade) every ledger batch proof: node scripts/ots-audit.mjs <ledger-dir> [--write] [--selftest]
// Prints one line per batch: calendars, Bitcoin height/time verified at two explorers, TSA times. --write saves upgrades.
import { readFileSync, writeFileSync, readdirSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import * as ots from '../monitor/ots.mjs';
import * as tsa from '../monitor/tsa.mjs';

const dir = process.argv.slice(2).find(a => !a.startsWith('--')), write = process.argv.includes('--write');
if (process.argv.includes('--selftest')) {
  // Known public proof: hello-world.txt, Bitcoin block 358391 (opentimestamps examples). Checks byte order end to end.
  const base = 'https://raw.githubusercontent.com/opentimestamps/javascript-opentimestamps/master/examples/';
  const [d, p] = await Promise.all(['hello-world.txt', 'hello-world.txt.ots'].map(async f => Buffer.from(await (await fetch(base + f)).arrayBuffer())));
  console.log('selftest hello-world', JSON.stringify(await ots.verify(p, d)));
  const t = await tsa.timestamp(Buffer.from('first-seen selftest ' + new Date().toISOString()));
  console.log('selftest tsa', Object.fromEntries(Object.entries(t.tokens).map(([n, b]) => [n, tsa.inspect(b).genTime])), t.errors);
}
if (!dir) process.exit(0);
const root = join(dir, 'commitments'); let n = 0, btc = 0, pend = 0;
for (const day of readdirSync(root).sort()) for (const f of readdirSync(join(root, day)).filter(x => x.endsWith('.txt')).sort()) {
  const path = join(root, day, f), data = readFileSync(path); n++;
  let line = `${day}/${f}`;
  if (!existsSync(path + '.ots')) { console.log(line, 'NO-OTS'); continue; }
  let proof = readFileSync(path + '.ots');
  const u = await ots.upgrade(proof, { timeout: 45000 });
  if (u.proof) { proof = u.proof; if (write) writeFileSync(path + '.ots', proof); line += ' upgraded-now'; }
  const cals = [...new Set(ots.attestations(ots.parse(proof).ts).filter(a => a.type === 'pending').map(a => new URL(a.uri).host.split('.')[0]))];
  const v = await ots.verify(proof, data);
  if (v.ok) btc++; else pend++;
  const t = ['digicert', 'sectigo'].filter(x => existsSync(`${path}.${x}.tsr`)).map(x => `${x}=${tsa.inspect(readFileSync(`${path}.${x}.tsr`), createHash('sha256').update(data).digest()).genTime}`);
  console.log(line, `cal=${cals.join(',')}`, v.ok ? `BITCOIN block=${v.height} time=${v.time} explorers=${v.explorers.filter(e => e.match).length}` : `PENDING ${v.reason}`, t.join(' '), u.errors.length ? `errors=${u.errors.join('|')}` : '');
}
console.log(`batches=${n} bitcoin_verified=${btc} pending=${pend} write=${write}`);
