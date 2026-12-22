import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { Agent, fetch as undiciFetch } from 'undici';

process.env.REGISTRY_TIMEOUT_MS = '300';
process.env.DOWNLOAD_IDLE_MS = '200';
process.env.ARCHIVE_MAX_BYTES = '100000';
const { getBuffer, getJson, setFetch } = await import('../../src/engine/registry/http.js');

// 19 Dec: timed-out downloads kept their keep-alive socket and buffered on in the background; with 32 sockets per host
// the next downloads queued behind them and timed out too (scan errors 1% -> 30% in 4 h, native RSS growth).
test('a timed-out download is aborted: its socket is freed and the next request on a 1-socket pool succeeds', { timeout: 5000 }, async () => {
  let closed = 0;
  const server = http.createServer((req, res) => {
    if (req.url === '/stall') { res.writeHead(200, { 'content-type': 'application/octet-stream' }); res.write('x'); req.socket.on('close', () => closed++); return; }
    res.writeHead(200, { 'content-type': 'application/json' }); res.end('{"ok":true}');
  });
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  const agent = new Agent({ connections: 1, keepAliveTimeout: 30e3 });
  setFetch((url, init = {}) => undiciFetch(url, { ...init, dispatcher: agent }));
  try {
    await assert.rejects(getBuffer(`${base}/stall`), /timeout after 200 ms/);
    await new Promise(r => setTimeout(r, 50));
    assert.equal(closed, 1, 'stalled download aborted (socket closed)');
    assert.deepEqual(await getJson(`${base}/ok`), { ok: true }, 'pool slot free again');
  } finally { await agent.close(); server.closeAllConnections?.(); server.close(); }
});

// 20 Dec: big archives sharing the uplink all crossed the fixed 60 s deadline together while still downloading.
test('a slow download that keeps making progress is not cut off; an oversized one is refused before download', { timeout: 5000 }, async () => {
  const server = http.createServer((req, res) => {
    if (req.url === '/slow') { res.writeHead(200, { 'content-type': 'application/octet-stream' }); let i = 0; const t = setInterval(() => { res.write(Buffer.alloc(1000, 97)); if (++i === 8) { clearInterval(t); res.end(); } }, 120); return; }
    if (req.url === '/huge') { res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': String(5e6) }); res.write(Buffer.alloc(1000)); return; }
    res.writeHead(404); res.end();
  });
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  const agent = new Agent({ connections: 1, keepAliveTimeout: 30e3 });
  setFetch((url, init = {}) => undiciFetch(url, { ...init, dispatcher: agent }));
  try {
    const buf = await getBuffer(`${base}/slow`); // ~960 ms in all, longer than the old 600 ms deadline
    assert.equal(buf.length, 8000);
    await assert.rejects(getBuffer(`${base}/huge`), /archive too large/);
    await assert.rejects(getBuffer(`${base}/nope`), /HTTP 404/, 'pool slot free after the refused archive');
  } finally { await agent.close(); server.closeAllConnections?.(); server.close(); }
});

test('size-capped archives are recognised for a skipped-size row (no retry, no silent drop)', async () => {
  const { sizeSkip } = await import('../../monitor/size-skip.mjs');
  assert.equal(sizeSkip('archive too large (534000000 bytes > 256000000) for https://registry.npmjs.org/x.tgz'), 534000000);
  assert.equal(sizeSkip('archive too large (over 256000000 bytes) for https://x'), 256000000);
  assert.equal(sizeSkip('timeout after 30000 ms for https://x'), null);
});
