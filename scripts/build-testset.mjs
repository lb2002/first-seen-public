// Test set: confirmed-malicious npm versions from the public Gatekeeper ledger (OSV/GHSA confirmed) that are still
// downloadable, plus benign versions: popular packages (incl. hard negatives with install scripts) and recent random releases.
import fs from 'node:fs';
const ledger = process.argv[2] || '/tmp/gk-ledger/revealed';
const lines = fs.readdirSync(ledger).flatMap(f => fs.readFileSync(`${ledger}/${f}`, 'utf8').trim().split('\n')).map(l => JSON.parse(l));
const conf = lines.filter(l => (l.osv_ids || []).length || (l.ghsa_ids || []).length).map(l => ({ ...JSON.parse(l.line), osv: l.osv_ids, ghsa: l.ghsa_ids, earliest_public: l.earliest_public }));
const uniq = [...new Map(conf.map(c => [`${c.package}@${c.version}`, c])).values()];
const malicious = [];
for (const c of uniq) {
  const r = await fetch('https://registry.npmjs.org/' + c.package.replace('/', '%2f'));
  if (r.status !== 200) continue;
  const p = await r.json();
  if (p.versions?.[c.version]?.dist?.tarball) malicious.push({ ecosystem: 'npm', name: c.package, version: c.version, label: 'malicious', flagged_at: c.flagged_at, earliest_public: c.earliest_public, ids: [...(c.osv || []), ...(c.ghsa || [])] });
}
const hard = ['sharp', 'esbuild', 'bcrypt', 'puppeteer', 'prisma', '@prisma/client', 'electron', 'husky', 'core-js', 'sqlite3', 'canvas', 'node-sass', 'cypress', 'playwright', 'turbo', 'nx', 'protobufjs', 'msw', 'es5-ext', 'nodemon', 'node-gyp', 'fsevents', 'better-sqlite3', 'bufferutil', 'utf-8-validate', 'deasync', 'grpc', 're2', 'argon2', 'leveldown'];
const plain = ['express', 'react', 'lodash', 'axios', 'chalk', 'commander', 'dotenv', 'zod', 'vite', 'typescript', 'eslint', 'jest', 'next', 'vue', 'ws', 'pg', 'mongoose', 'date-fns', 'uuid', 'semver', 'yargs', 'debug', 'glob', 'rxjs', 'tslib', 'minimist', 'socket.io', 'redis', 'winston', 'cheerio', 'jsonwebtoken', 'passport', 'graphql', 'knex', 'sequelize', 'ethers', 'discord.js', 'openai', '@anthropic-ai/sdk', '@modelcontextprotocol/sdk'];
// MCP servers from the npm search API: the tools AI agents install with `npx -y`
const search = await (await fetch('https://registry.npmjs.org/-/v1/search?text=mcp%20server&size=60')).json().catch(() => null);
const recent = (search?.objects || []).map(o => ({ ecosystem: 'npm', name: o.package.name, version: o.package.version, label: 'unlabeled-mcp' })).slice(0, 40);
const benign = [...hard, ...plain].map(n => ({ ecosystem: 'npm', name: n, version: null, label: 'benign', hard: hard.includes(n) }));
const pyBenign = ['requests', 'numpy', 'pandas', 'cryptography', 'psycopg2', 'pillow', 'lxml', 'grpcio', 'torch', 'boto3', 'setuptools', 'pyyaml', 'urllib3', 'paramiko', 'pycryptodome'].map(n => ({ ecosystem: 'pypi', name: n, version: null, label: 'benign' }));
fs.writeFileSync('test/testset.json', JSON.stringify({ built: new Date().toISOString(), malicious, benign: [...benign, ...pyBenign], recent }, null, 1));
console.log({ malicious: malicious.length, benign: benign.length + pyBenign.length, recent: recent.length });
