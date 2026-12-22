import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseCratesPage, cratesRecent } from '../../monitor/feeds.mjs';

const NOW = Date.parse('2026-12-18T08:00:00Z');
const crate = (name, v, updated, created = '2020-01-01T00:00:00Z') => ({ name, newest_version: v, max_version: '9.9.9', updated_at: updated, created_at: created });

test('parseCratesPage takes newest_version (last published), marks crates under a day old as new', () => {
  const rows = parseCratesPage({ crates: [crate('greentic-mcp', '1.2.0-dev.5', '2026-12-18T07:59:00Z'), crate('numkeys', '1.1.0', '2026-12-18T07:58:00Z', '2026-12-18T07:58:00Z'), { name: 'broken' }] }, NOW);
  assert.deepEqual(rows.map(r => [r.name, r.version, r.isNew]), [['greentic-mcp', '1.2.0-dev.5', false], ['numkeys', '1.1.0', true]]);
});

test('cratesRecent pages back until it reaches since, keeps only newer updates, no gap', async () => {
  const pages = [
    { crates: Array.from({ length: 100 }, (_, i) => crate(`a${i}`, '1.0.0', new Date(NOW - i * 1000).toISOString())) },
    { crates: Array.from({ length: 100 }, (_, i) => crate(`b${i}`, '1.0.0', new Date(NOW - (100 + i) * 1000).toISOString())) },
  ];
  const urls = [];
  const orig = globalThis.fetch;
  globalThis.fetch = async url => { urls.push(url); const p = Number(/[?&]page=(\d+)/.exec(url)[1]); return { ok: true, json: async () => pages[p - 1] || { crates: [] } }; };
  try {
    const r = await cratesRecent(new Date(NOW - 150e3).toISOString(), { now: NOW });
    assert.equal(r.gap, false);
    assert.equal(urls.length, 2);
    assert.ok(urls.every(u => u.includes('sort=recent-updates') && u.includes('per_page=100')));
    assert.equal(r.releases.length, 150);
  } finally { globalThis.fetch = orig; }
});

test('cratesRecent reports a gap when maxPages do not reach since', async () => {
  const orig = globalThis.fetch;
  globalThis.fetch = async url => { const p = Number(/[?&]page=(\d+)/.exec(url)[1]); return { ok: true, json: async () => ({ crates: Array.from({ length: 100 }, (_, i) => crate(`c${p}-${i}`, '0.1.0', new Date(NOW - (p * 100 + i) * 100).toISOString())) }) }; };
  try {
    const r = await cratesRecent(new Date(NOW - 3600e3).toISOString(), { now: NOW, maxPages: 1 });
    assert.equal(r.gap, true);
    assert.equal(r.releases.length, 100);
  } finally { globalThis.fetch = orig; }
});

test('cratesRecent retries once on a bare "fetch failed"', async () => {
  const orig = globalThis.fetch; let n = 0;
  globalThis.fetch = async () => { if (n++ === 0) throw new TypeError('fetch failed'); return { ok: true, json: async () => ({ crates: [crate('x', '1.0.0', new Date(NOW - 1000).toISOString())] }) }; };
  try { const r = await cratesRecent(new Date(NOW - 60e3).toISOString(), { now: NOW }); assert.equal(n, 2); assert.equal(r.releases.length, 1); }
  finally { globalThis.fetch = orig; }
});

test('fetch failed carries the cause code and host', async () => {
  const { explain } = await import('../../src/engine/registry/http.js');
  const e = new TypeError('fetch failed'); e.cause = Object.assign(new Error('getaddrinfo EAI_AGAIN registry.npmjs.org'), { code: 'EAI_AGAIN' });
  const x = explain(e, 'https://registry.npmjs.org/left-pad');
  assert.match(x.message, /^fetch failed \(EAI_AGAIN registry\.npmjs\.org\): getaddrinfo/);
  const other = new Error('HTTP 500'); assert.equal(explain(other, 'https://x.y/'), other);
});

test('keep-alive agent: registry fetches go through undici and reuse the socket', async () => {
  const { createServer } = await import('node:http');
  const { useKeepAliveAgent } = await import('../../monitor/net.mjs');
  const { getJson, setFetch } = await import('../../src/engine/registry/http.js');
  const sockets = new Set();
  const srv = createServer((req, res) => { sockets.add(req.socket); res.setHeader('content-type', 'application/json'); res.end('{"ok":1}'); });
  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  const agent = useKeepAliveAgent({});
  try {
    const url = `http://127.0.0.1:${srv.address().port}/x`;
    assert.deepEqual(await getJson(url), { ok: 1 });
    await new Promise(r => setTimeout(r, 50)); // the socket goes back to the pool once the body is done
    assert.deepEqual(await getJson(url), { ok: 1 });
    assert.equal(sockets.size, 1, 'second request reused the connection');
    assert.equal(useKeepAliveAgent({ NET_AGENT: '0' }), null);
  } finally { setFetch(globalThis.fetch.bind(globalThis)); await agent.close(); srv.closeAllConnections?.(); await new Promise(r => srv.close(r)); }
});
