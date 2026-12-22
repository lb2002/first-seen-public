import fs from 'node:fs';
const c = JSON.parse(fs.readFileSync('test/testset-clean.json'));
const pk = new Map(), out = [];
for (const m of c.malicious) {
  if (/^0\.0\.0-stage$/.test(m.version)) continue;
  const r = await fetch('https://api.osv.dev/v1/query', { method: 'POST', body: JSON.stringify({ package: { name: m.name, ecosystem: 'npm' }, version: m.version }) });
  const v = ((await r.json()).vulns || []).filter(x => x.id.startsWith('MAL-'));
  const adv = v.map(x => new Date(x.published)).sort((a, b) => a - b)[0];
  if (!pk.has(m.name)) pk.set(m.name, await fetch(`https://registry.npmjs.org/${m.name.replace('/', '%2f')}`).then(r => r.json()).catch(() => null));
  const t = pk.get(m.name)?.time?.[m.version];
  if (adv && t) out.push({ k: `${m.name}@${m.version}`, days: (adv - new Date(t)) / 864e5 });
}
out.sort((a, b) => a.days - b.days);
const med = out[Math.floor(out.length / 2)]?.days;
console.log(out.length, 'median days', med?.toFixed(1), '>7d', out.filter(o => o.days > 7).length, '<1d', out.filter(o => o.days < 1).length);
console.log(out.map(o => `${o.k} ${o.days.toFixed(1)}`).join('\n'));
