// Hugging Face scans must not hold a monitor worker: model files get a time budget, the rest is marked 'not read'.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { setFetch } from '../../src/engine/registry/http.js';
import { fetchFiles } from '../../src/engine/registry/huggingface.js';

test('slow model files past the budget are marked not read; fast ones are still scanned', async () => {
  const pkl = Buffer.from([0x80, 2, 0x63, ...Buffer.from('os\nsystem\n'), 0x2e]); // GLOBAL os.system, STOP
  const slow = Buffer.from([0x80, 2, 0x4e, 0x2e]);
  try {
    setFetch(async url => {
      url = String(url);
      if (url.includes('/slow.bin')) { await new Promise(r => setTimeout(r, 1500)); return new Response(slow, { status: 200 }); }
      if (url.includes('/evil.pkl')) return new Response(pkl, { status: 200 });
      return new Response('nf', { status: 404 });
    });
    const info = { name: 'acme/m', version: 'abc', files: [], ggufFiles: [],
      pickleFiles: [{ path: 'slow.bin', size: 10 }, { path: 'evil.pkl', size: 20 }, { path: 'slow2.bin', size: 30 }] };
    const t0 = Date.now();
    const pkg = await fetchFiles(info, { budgetMs: 300 });
    assert.ok(Date.now() - t0 < 1200, `took ${Date.now() - t0} ms`);
    const read = name => { const k = pkg.paths().find(x => x.includes(name)); return k ? pkg.text(k) : ''; };
    assert.match(read('evil.pkl'), /os\.system/);
    assert.match(read('slow.bin'), /not read \(time budget/);
  } finally { setFetch(globalThis.fetch.bind(globalThis)); }
});
