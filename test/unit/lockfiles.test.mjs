// Lockfile parsers for the merge check: npm, yarn (v1 + Berry), pnpm (v5/v6/v9), bun, uv/poetry, Pipfile.lock.
// The npm fixtures are real lockfiles of the same project (aliases, scoped names, peer suffixes) and must agree.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { kindOf, changedPackages, npmLock, yarnLock, pnpmLock, bunLock, pyLock, pipfileLock } from '../../src/engine/sources/manifests.js';

const F = f => readFileSync(join(dirname(fileURLToPath(import.meta.url)), '..', 'fixtures', 'lockfiles', f), 'utf8');
const keys = o => Object.keys(o).sort();

test('kindOf finds lockfiles in subfolders (monorepos)', () => {
  for (const [p, k] of [['apps/web/package-lock.json', 'npm-lock'], ['npm-shrinkwrap.json', 'npm-lock'], ['packages/a/yarn.lock', 'yarn-lock'], ['pnpm-lock.yaml', 'pnpm-lock'], ['bun.lock', 'bun-lock'], ['svc/api/poetry.lock', 'py-lock'], ['uv.lock', 'py-lock'], ['Pipfile.lock', 'pipfile-lock'], ['crates/x/Cargo.lock', 'cargo-lock'], ['api/Gemfile.lock', 'gemfile-lock'], ['backend/requirements-dev.txt', 'pypi-req']]) assert.equal(kindOf(p), k, p);
  assert.equal(kindOf('docs/yarn.lock.md'), null);
});

test('npm, yarn v1, yarn Berry, pnpm v9 and bun lockfiles of one project give the same packages', () => {
  const want = keys(npmLock(F('package-lock.json')));
  assert.equal(want.length, 23);
  assert.ok(want.includes('ms@2.1.3') && want.includes('string-width@4.2.3') && want.includes('string-width@5.1.2'), 'aliases (my-ms, string-width-cjs) resolve to the real package');
  assert.ok(!want.some(k => /cjs@|my-ms@/.test(k)), 'alias names never reach the registry check (they "do not exist publicly")');
  for (const [name, f] of [['yarn-v1.lock', yarnLock], ['yarn-berry.lock', yarnLock], ['pnpm-v9.yaml', pnpmLock], ['bun.lock', bunLock]]) assert.deepEqual(keys(f(F(name))), want, name);
});

test('pnpm v5 and v6 keys, peer suffixes', () => {
  const v6 = "lockfileVersion: '6.0'\n\npackages:\n\n  /@babel/core@7.24.0:\n    resolution: {integrity: sha512-x}\n\n  /react-dom@18.3.1(react@18.3.1):\n    resolution: {integrity: sha512-y}\n\n  github.com/foo/bar/abc123:\n    resolution: {tarball: https://codeload.github.com/foo/bar/tar.gz/abc123}\n";
  assert.deepEqual(keys(pnpmLock(v6)), ['@babel/core@7.24.0', 'react-dom@18.3.1']);
  const v5 = 'lockfileVersion: 5.4\n\npackages:\n\n  /@types/node/20.1.0:\n    resolution: {integrity: sha512-x}\n\n  /react-dom/18.2.0_react@18.2.0:\n    resolution: {integrity: sha512-y}\n';
  assert.deepEqual(keys(pnpmLock(v5)), ['@types/node@20.1.0', 'react-dom@18.2.0']);
});

test('workspace links, git and file sources are skipped', () => {
  const lock = JSON.stringify({ lockfileVersion: 3, packages: { '': {}, 'packages/a': { version: '1.0.0' }, 'node_modules/a': { resolved: 'packages/a', link: true }, 'node_modules/g': { version: '1.0.0', resolved: 'git+ssh://git@github.com/x/g.git#abc' }, 'node_modules/ok': { version: '2.0.0', resolved: 'https://registry.npmjs.org/ok/-/ok-2.0.0.tgz' } } });
  assert.deepEqual(keys(npmLock(lock)), ['ok@2.0.0']);
  const y1 = 'g@github:x/g:\n  version "1.0.0"\n  resolved "https://codeload.github.com/x/g/tar.gz/abc"\n\nok@^2:\n  version "2.0.0"\n  resolved "https://registry.yarnpkg.com/ok/-/ok-2.0.0.tgz"\n';
  assert.deepEqual(keys(yarnLock(y1)), ['ok@2.0.0']);
  const berry = '__metadata:\n  version: 8\n\n"a@workspace:packages/a":\n  version: 0.0.0-use.local\n  resolution: "a@workspace:packages/a"\n\n"ok@npm:^2":\n  version: 2.0.0\n  resolution: "ok@npm:2.0.0"\n\n"p@patch:p@npm%3A1.0.0#~/.yarn/patches/p.patch":\n  version: 1.0.0\n  resolution: "p@patch:p@npm%3A1.0.0#~/.yarn/patches/p.patch::version=1.0.0"\n';
  assert.deepEqual(keys(yarnLock(berry)), ['ok@2.0.0']);
});

test('npm lockfile v1 (dependencies tree) with nested and aliased packages', () => {
  const v1 = JSON.stringify({ lockfileVersion: 1, dependencies: { a: { version: '1.0.0', dependencies: { b: { version: '2.0.0' } } }, b: { version: '1.0.0' }, al: { version: 'npm:ms@2.1.3' }, g: { version: 'github:x/g#abc' } } });
  assert.deepEqual(keys(npmLock(v1)), ['a@1.0.0', 'b@1.0.0', 'b@2.0.0', 'ms@2.1.3']);
});

test('uv.lock, poetry.lock and Pipfile.lock', () => {
  const uv = keys(pyLock(F('uv.lock')));
  assert.ok(uv.includes('requests@2.32.3') && uv.some(k => k.startsWith('certifi@')), uv.join());
  assert.ok(!uv.some(k => k.startsWith('uvp@')), 'the project itself (editable/virtual) is skipped');
  const poetry = '[[package]]\nname = "Requests"\nversion = "2.32.3"\ndescription = "HTTP"\noptional = false\n\n[[package]]\nname = "mylib"\nversion = "0.1.0"\n\n[package.source]\ntype = "git"\nurl = "https://github.com/x/mylib.git"\nreference = "main"\n\n[[package]]\nname = "idna"\nversion = "3.7"\n\n[metadata]\nlock-version = "2.0"\n';
  assert.deepEqual(keys(pyLock(poetry)), ['idna@3.7', 'requests@2.32.3']);
  const pip = JSON.stringify({ _meta: {}, default: { requests: { version: '==2.32.3' }, mine: { git: 'https://github.com/x/mine.git', ref: 'abc' }, local: { path: '.', editable: true } }, develop: { pytest: { version: '==8.3.2' } } });
  assert.deepEqual(keys(pipfileLock(pip)), ['pytest@8.3.2', 'requests@2.32.3']);
});

test('changedPackages reports only name@version pairs the lockfile did not have, including a new nested copy', () => {
  const before = JSON.stringify({ lockfileVersion: 3, packages: { '': {}, 'node_modules/ms': { version: '2.0.0' } } });
  const after = JSON.stringify({ lockfileVersion: 3, packages: { '': {}, 'node_modules/ms': { version: '2.0.0' }, 'node_modules/debug': { version: '4.4.0' }, 'node_modules/debug/node_modules/ms': { version: '2.1.3' } } });
  assert.deepEqual(changedPackages('apps/web/package-lock.json', before, after).map(p => `${p.ecosystem}:${p.name}@${p.version}`).sort(), ['npm:debug@4.4.0', 'npm:ms@2.1.3']);
  const y = changedPackages('yarn.lock', '', F('yarn-v1.lock'));
  assert.equal(y.length, 23); assert.ok(y.every(p => p.ecosystem === 'npm' && p.source === 'lockfile'));
  assert.deepEqual(changedPackages('poetry.lock', '', '[[package]]\nname = "idna"\nversion = "3.7"\n').map(p => `${p.ecosystem}:${p.name}@${p.version}`), ['pypi:idna@3.7']);
});

test('requirements.txt and pyproject: direct URL and path references are not looked up on PyPI', () => {
  const req = 'requests==2.32.3 \\\n    --hash=sha256:abc\nDjango>=4\nzope.interface===6.0\nmylib @ git+https://github.com/x/mylib.git\nlocal @ file:///tmp/x\n-e ./pkg\n./wheels/x.whl\nuvicorn[standard]==0.30.1 ; python_version >= "3.8"\n';
  assert.deepEqual(changedPackages('services/api/requirements.txt', '', req).map(p => `${p.name}@${p.version}`), ['requests@2.32.3', 'django@null', 'zope.interface@6.0', 'uvicorn@0.30.1']);
  const py = '[project]\nname = "x"\ndependencies = [\n  "httpx==0.27.0",\n  "mylib @ git+https://github.com/x/mylib.git",\n  "rich>=13",\n]\n';
  assert.deepEqual(changedPackages('pyproject.toml', '', py).map(p => `${p.name}@${p.version}`), ['httpx@0.27.0', 'rich@null']);
});

test('package.json npm: aliases are checked under the real package name', () => {
  const out = changedPackages('package.json', '{}', JSON.stringify({ dependencies: { 'string-width-cjs': 'npm:string-width@^4.2.0', x: 'npm:@scope/real@1.2.3', y: '^1.0.0' } }));
  assert.deepEqual(out.map(p => [p.name, p.version, p.alias]), [['string-width', null, 'string-width-cjs'], ['@scope/real', '1.2.3', 'x'], ['y', null, undefined]]);
});
