import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { Agent, fetch as undiciFetch } from 'undici';

process.env.BIG_DOWNLOAD_BYTES = '1000';
process.env.BIG_DOWNLOAD_SLOTS = '1';
process.env.BIG_DOWNLOAD_WAIT_MS = '400';
process.env.DOWNLOAD_MAX_MS = '700';
const { getBuffer, setFetch, bigLane } = await import('../../src/engine/registry/http.js');

// 21 Dec: big nightly binaries shared the line, ~0.3 MB/s each, and all crossed the 100 s body limit together.
async function serve(t) {
  const server = http.createServer((req, res) => {
    const big = req.url.startsWith('/big'), ms = Number(new URL(req.url, 'http://x').searchParams.get('ms') || 150);
    const body = Buffer.alloc(big ? 3000 : 500, 97);
    res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': String(body.length) });
    res.write(body.subarray(0, 100)); setTimeout(() => res.end(body.subarray(100)), ms);
  });
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  const agent = new Agent({ connections: 8 });
  setFetch((url, init = {}) => undiciFetch(url, { ...init, dispatcher: agent }));
  t.after(async () => { await agent.close(); server.closeAllConnections?.(); server.close(); });
  return `http://127.0.0.1:${server.address().port}`;
}

test('big archives take turns; small ones never wait for the big lane', { timeout: 5000 }, async t => {
  const base = await serve(t);
  let peak = 0; const iv = setInterval(() => { peak = Math.max(peak, bigLane.active); }, 5);
  const t0 = Date.now();
  const big = [getBuffer(`${base}/big1?ms=150`), getBuffer(`${base}/big2?ms=150`)];
  await new Promise(r => setTimeout(r, 30));
  const small = await getBuffer(`${base}/small?ms=10`);
  const smallMs = Date.now() - t0;
  const [a, b] = await Promise.all(big);
  clearInterval(iv);
  assert.equal(small.length, 500); assert.equal(a.length, 3000); assert.equal(b.length, 3000);
  assert.ok(smallMs < 150, `small download did not wait behind big ones (${smallMs} ms)`);
  assert.equal(peak, 1, 'only one big body at a time');
  assert.equal(bigLane.active, 0); assert.equal(bigLane.waiting, 0);
});

test('a big download that cannot get a slot in time fails as a timeout (normal retries), and frees nothing it did not hold', { timeout: 5000 }, async t => {
  const base = await serve(t);
  const slow = getBuffer(`${base}/big-slow?ms=500`);
  await new Promise(r => setTimeout(r, 30));
  await assert.rejects(getBuffer(`${base}/big-late?ms=10`), /timeout after 400 ms waiting for a big-download slot/);
  assert.equal((await slow).length, 3000);
  assert.equal(bigLane.active, 0); assert.equal(bigLane.waiting, 0);
});

test('the 100 s download clock includes the slot wait, so wait + body never outlive the job timeout (#298)', { timeout: 5000 }, async t => {
  const base = await serve(t);
  const first = getBuffer(`${base}/big-a?ms=350`);
  await new Promise(r => setTimeout(r, 20));
  // waits ~330 ms for the slot (under the 400 ms wait cap), its last bytes arrive at 800 ms: over DOWNLOAD_MAX_MS 700 counted from the response, though only ~470 ms after the slot
  await assert.rejects(getBuffer(`${base}/big-b?ms=800`), /download over 700 ms/);
  assert.equal((await first).length, 3000);
  assert.equal(bigLane.active, 0); assert.equal(bigLane.waiting, 0);
});
