// Regressions from the 19 Dec end-to-end review.
import test from 'node:test';
import assert from 'node:assert/strict';
import { changedPackages, newOutsideSources } from '../../src/engine/index.js';
import { median } from '../../src/engine/network/feed.js';

test('pyproject: PEP 621 arrays with extras, poetry tables, no config keys as packages', () => {
  const text = `[build-system]\nrequires = ["hatchling>=1.20"]\nbuild-backend = "hatchling.build"\n[project]\nname = "x"\ndependencies = [\n  "requests[socks]==2.32.3",\n  "uvicorn[standard]>=0.30",\n  "fastapi>=0.110",\n  "pkg @ https://e.com/x.whl",\n]\n[project.optional-dependencies]\ndev = ["pytest==8.2.0"]\n[tool.ruff]\ntarget-version = "py311"\n[tool.pytest.ini_options]\naddopts = "-q"\n[tool.poetry.dependencies]\npython = "^3.10"\ndjango = "4.2.11"\nmylib = { path = "../mylib" }\n`;
  const got = Object.fromEntries(changedPackages('pyproject.toml', '', text).map(p => [p.name, p.version || '']));
  assert.deepEqual(Object.keys(got).sort(), ['django', 'fastapi', 'hatchling', 'pytest', 'requests', 'uvicorn']);
  assert.equal(got.requests, '2.32.3');
  assert.equal(got.django, '4.2.11');
});

test('median: mean of the two middle values for an even count', () => {
  assert.equal(median([1, 2, 3, 10]), 2.5);
  assert.equal(median([3, 1, 2]), 2);
  assert.equal(median([]), null);
});

test('rangeMax: simple npm ranges resolve to the highest matching release', async () => {
  const { rangeMax } = await import('../../src/engine/scan.js');
  const vs = ['1.0.0', '2.2.0', '2.6.9', '3.0.0-beta.1', '4.4.3', '0.14.2', '0.14.10'];
  assert.equal(rangeMax(vs, '2'), '2.6.9');
  assert.equal(rangeMax(vs, '^2'), '2.6.9');
  assert.equal(rangeMax(vs, '~2.2'), '2.2.0');
  assert.equal(rangeMax(vs, '^0.14.0'), '0.14.10');
  assert.equal(rangeMax(vs, '>=2.0.0'), '4.4.3');
  assert.equal(rangeMax(vs, '9'), null);
});

test('CLI checks GitHub Actions workflows (by path and in a folder run), no network needed', async () => {
  const { spawnSync } = await import('node:child_process');
  const { mkdtempSync, mkdirSync, writeFileSync } = await import('node:fs');
  const { join, resolve } = await import('node:path');
  const { tmpdir } = await import('node:os');
  const cli = resolve('bin/first-seen.mjs');
  const dir = mkdtempSync(join(tmpdir(), 'fs-wf-'));
  mkdirSync(join(dir, '.github/workflows'), { recursive: true });
  writeFileSync(join(dir, '.github/workflows/ci.yml'), 'on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: tj-actions/changed-files@v44\n');
  const run = (...args) => spawnSync(process.execPath, [cli, '--offline', '--blind', ...args], { cwd: dir, encoding: 'utf8', env: { ...process.env, FIRST_SEEN_ONLINE: '0' }, timeout: 60000 });
  const byPath = run('.github/workflows/ci.yml');
  assert.equal(byPath.status, 2, byPath.stderr);
  assert.match(byPath.stdout, /BLOCK action tj-actions\/changed-files@v44 .*CVE-2025-30066/);
  assert.match(byPath.stdout, /\.github\/workflows\/ci\.yml:7/);
  const folder = run();
  assert.equal(folder.status, 2);
  assert.match(folder.stderr, /checking \.github\/workflows\/ci\.yml in this folder/);
  writeFileSync(join(dir, '.github/workflows/ci.yml'), 'jobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n');
  assert.equal(run('.github/workflows/ci.yml').status, 0);
});

test('Cargo.toml: [workspace.dependencies] is read (a monorepo root lists its crates there)', async () => {
  const { cargoDeps } = await import('../../src/engine/sources/manifests.js');
  const deps = cargoDeps('[workspace]\nmembers = ["a", "b"]\n\n[workspace.dependencies]\nserde_json = "1.0"\ntokio = { version = "=1.40.0", features = ["full"] }\nlocal = { path = "crates/local" }\n\n[workspace.package]\nversion = "0.1.0"\n');
  assert.deepEqual(Object.keys(deps).sort(), ['serde_json', 'tokio']);
  assert.equal(deps.tokio, '1.40.0');
  assert.ok(!('version' in deps) && !('members' in deps), 'no config keys as crates');
});

test('dependencies from a URL, git repo or extra index are a Warn row, never checked as the same-named registry package', () => {
  const before = JSON.stringify({ dependencies: { chalk: '5.3.0', lib: 'file:../lib' } });
  const after = JSON.stringify({ dependencies: { chalk: '5.3.0', lib: 'file:../lib', lodash: 'https://evil.example/lodash-4.17.21.tgz', x: 'github:evil/x', y: 'evil/y#main' } });
  assert.deepEqual(changedPackages('package.json', before, after), [], 'the tarball URL is not scanned as npm:lodash@latest');
  assert.deepEqual(newOutsideSources('package.json', before, after).map(o => o.name), ['lodash', 'x', 'y']);
  const lock = r => JSON.stringify({ packages: { '': {}, 'node_modules/a': { version: '1.0.0', resolved: 'https://mirror.corp/a/-/a-1.0.0.tgz' }, 'node_modules/b': { version: '1.0.0', resolved: 'https://mirror.corp/b/-/b-1.0.0.tgz' }, 'node_modules/c': { version: '2.0.0', resolved: r } } });
  assert.deepEqual(newOutsideSources('package-lock.json', lock('https://mirror.corp/c/-/c-2.0.0.tgz'), lock('https://mirror.corp/c/-/c-2.0.0.tgz')), [], 'a company mirror is not flagged');
  assert.deepEqual(newOutsideSources('package-lock.json', lock('https://mirror.corp/c/-/c-2.0.0.tgz'), lock('https://evil.example/c-2.0.0.tgz')).map(o => o.name), ['c'], 'lockfile entry rerouted to another host');
  assert.deepEqual(newOutsideSources('requirements.txt', 'requests==2.31.0\n', 'requests==2.31.0\n--extra-index-url https://pypi.evil.example/simple\nfoo @ https://x.example/foo.whl\n').map(o => o.name), ['--extra-index-url', 'foo']);
  assert.deepEqual(newOutsideSources('Cargo.toml', '[dependencies]\n', '[dependencies]\nserde = { git = "https://github.com/evil/serde" }\n').map(o => o.name), ['serde']);
  assert.deepEqual(newOutsideSources('Gemfile', "source 'https://rubygems.org'\n", "source 'https://rubygems.org'\ngem 'rails', github: 'evil/rails'\n").map(o => o.name), ['rails']);
  assert.deepEqual(newOutsideSources('package.json', after, after), [], 'unchanged remote dependencies are not repeated on every PR');
});
