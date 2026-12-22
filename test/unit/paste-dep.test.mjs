// npm dependency from a paste host (T-Mobile/Digits dependency-confusion probes, 20 Dec 2026: 23 x 1.0.0, all with
// "f9d6-inner": "https://paste.rs/O4fYb"; judged malicious but held, because no hard fact fired). Inert manifests only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { PackageFiles } from '../../src/engine/files.js';
import { scoreContent, pasteHostUrl } from '../../src/engine/triage/content.js';
import { THEFT_FACTS } from '../../src/engine/verdict/gate.js';

const pkgOf = files => { const p = new PackageFiles(); for (const [k, v] of Object.entries(files)) p.add(k, Buffer.from(v)); return p; };
const manifest = deps => JSON.stringify({ name: 'tmobile-example', version: '1.0.0', main: 'index.js', dependencies: deps });

test('paste-host dependency is build_dep_url, a hard theft fact', () => {
  const c = scoreContent(pkgOf({ 'package.json': manifest({ 'f9d6-inner': 'https://paste.rs/O4fYb' }), 'index.js': 'module.exports = require("f9d6-inner");\n' }));
  assert.ok(c.strong.includes('build_dep_url'), c.rules.join());
  assert.ok(THEFT_FACTS.has('build_dep_url'));
  assert.match(c.hits.find(h => h.rule === 'build_dep_url').snippet, /f9d6-inner.*paste\.rs/);
});

test('ordinary git/URL dependencies stay hints, not facts', () => {
  for (const spec of ['github:user/repo', 'git+https://github.com/user/repo.git#main', 'https://codeload.github.com/u/r/tar.gz/main',
    'https://registry.npmjs.org/x/-/x-1.0.0.tgz', '^1.2.3', 'file:../local', 'https://gitlab.com/u/r/-/archive/main/r.tar.gz']) {
    const c = scoreContent(pkgOf({ 'package.json': manifest({ dep: spec }), 'index.js': '' }));
    assert.ok(!c.rules.includes('build_dep_url'), spec);
  }
});

test('pasteHostUrl matches paste sites, file drops, tunnels and raw IPs only', () => {
  for (const u of ['https://paste.rs/O4fYb', 'http://pastebin.com/raw/x', 'https://0x0.st/abc.tgz', 'https://files.catbox.moe/a.tgz',
    'https://abc.trycloudflare.com/p.tgz', 'http://203.0.113.7:8080/p.tgz', 'git+https://transfer.sh/x/p.tgz',
    'https://tmpfiles.org/dl/weAnhgM74dQw/f9d6-inner-1.0.0.tgz', 'https://pixeldrain.com/api/file/x', 'https://temp.sh/abc/p.tgz']) assert.ok(pasteHostUrl(u), u);
  for (const u of ['https://github.com/u/r', 'https://notpaste.rs.example.com/x', 'https://example.com/paste.rs', '1.0.0', '',
    'http://10.0.0.5/a.tgz', 'http://127.0.0.1:4873/a.tgz', 'http://172.20.1.1/a.tgz', 'http://192.168.0.43/a.tgz', 'http://169.254.1.1/a.tgz', 'http://100.64.0.1/a.tgz']) assert.ok(!pasteHostUrl(u), u);
});
