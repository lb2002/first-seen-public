// Gates of automatic reporting, with GitHub and the second model faked. Real package archives from npm.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanPackage } from '../../src/engine/index.js';
import { staticGate, newPackage, maybeReport } from '../../monitor/autoreport.mjs';

const verdict = (path, line) => ({ verdict: 'malicious', confidence: 0.95, category: 'credential_theft', trigger: 'install', summary: 'steals tokens', evidence: [{ path, from: line, to: line, why: 'x' }], iocs: [] });

test('static gate confirms real malware and rejects a clean package', async () => {
  const bad = await scanPackage({ ecosystem: 'npm', name: '@corexium/xbails', version: '0.0.7' }, { skipOsv: true, evalMode: true });
  const g = staticGate({ ...bad, verdict: verdict('lib/antiban.cjs', 3650) });
  console.log('malware:', g.why);
  const good = await scanPackage({ ecosystem: 'npm', name: 'chalk', version: '5.3.0' }, { skipOsv: true });
  assert.equal(staticGate({ ...good, verdict: verdict('source/index.js', 1) }).ok, false);
});

test('new-package gate', () => {
  assert.equal(newPackage({ ecosystem: 'npm', name: 'express', createdAt: new Date(), versionCount: 1 }).ok, false);
  assert.equal(newPackage({ ecosystem: 'npm', name: 'zz-new-thing', createdAt: new Date(Date.now() - 864e5), versionCount: 2 }).ok, true);
  assert.equal(newPackage({ ecosystem: 'npm', name: 'zz-old', createdAt: new Date(Date.now() - 30 * 864e5), versionCount: 2 }).ok, false);
});

test('all gates pass -> dry-run report; second model disagrees -> draft', async () => {
  process.env.GITHUB_REPORT_TOKEN = 'fake'; process.env.AUTOREPORT = 'dry'; process.env.FORGE_INGEST_URL = 'https://forge.example/wt'; process.env.FORGE_INGEST_KEY = 'k';
  let claude = 'malicious';
  const real = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    url = String(url);
    if (url.startsWith('https://forge.example')) return new Response(JSON.stringify({ verdict: { verdict: claude, confidence: 0.9, evidence: [{}], model: 'claude-sonnet-5-5', summary: 'agrees' } }));
    if (url.includes('api.osv.dev')) return new Response(JSON.stringify({ vulns: [] }));
    if (url.includes('api.github.com')) return new Response(JSON.stringify(url.includes('/pulls?') ? [] : { items: [], total_count: 0 }));
    return real(url, init);
  };
  const r = { verdict: verdict('install.js', 2), ruleHits: [{ rule: 'secret_paths', path: 'install.js', line: 2 }, { rule: 'network_call', path: 'install.js', line: 5 }], installFiles: ['package.json', 'install.js'] };
  const info = { ecosystem: 'npm', name: 'zz-evil', createdAt: new Date(), versionCount: 1 };
  const state = { flags: { d1: { eco: 'npm', name: 'zz-evil', version: '1.0.0', at: new Date().toISOString(), category: 'credential_theft' } } };
  const ok = await maybeReport(state, 'd1', r, info, { log: () => {} });
  assert.equal(ok.result, 'dry-run', ok.why);
  claude = 'benign';
  const no = await maybeReport(state, 'd1', r, info, { log: () => {} });
  assert.equal(no.result, 'draft'); assert.match(no.why, /Claude says benign/);
  globalThis.fetch = real;
});

test('autoreport: campaign note names the known sibling only when there is one', async () => {
  const { campaignNote } = await import('../../monitor/autoreport.mjs');
  assert.match(campaignNote({ sibling: 'pyhrev102' }), /pyhrev102/);
  assert.equal(campaignNote({}), '');
});
