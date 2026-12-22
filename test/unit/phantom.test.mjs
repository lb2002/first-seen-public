import test from 'node:test';
import assert from 'node:assert/strict';
import { isPlatformBuild, inComment, scopedImports } from '../../src/engine/triage/phantom.js';
test('real per-platform builds are exempt', () => {
  assert.ok(isPlatformBuild('@img/sharp-libvips-linux-x64', 'sharp', ['@img/sharp-libvips-linux-x64']));
  assert.ok(isPlatformBuild('@nx/nx-linux-x64-gnu', 'nx', ['@nx/nx-linux-x64-gnu']));
  assert.ok(isPlatformBuild('@swc/core-darwin-arm64', '@swc/core', ['@swc/core-darwin-arm64']));
  assert.ok(isPlatformBuild('turbo-linux-64'.replace('64', 'x64'), 'turbo', ['turbo-linux-x64']));
});
test('evil-looking platform names are not exempt', () => {
  assert.equal(isPlatformBuild('evil-x64-helper', 'tailwind-kit', ['evil-x64-helper']), false, 'not a platform suffix');
  assert.equal(isPlatformBuild('@attacker/payload-linux-x64', 'tailwind-kit', ['@attacker/payload-linux-x64']), false, 'other scope and base');
  assert.equal(isPlatformBuild('@nx/nx-linux-x64-gnu', 'nx', []), false, 'must be optional');
  assert.equal(isPlatformBuild('@img/sharp-libvips-linux-x64', 'not-sharp', ['@img/sharp-libvips-linux-x64']), false);
});

test('unpublished scope named after the package itself is an internal package, not a hard fact', async () => {
  const { nameAffinity } = await import('../../src/engine/scan.js');
  assert.equal(nameAffinity('contentflurry', 'contentflurry'), true);
  assert.equal(nameAffinity('command-code', 'commandcode'), true);
  assert.equal(nameAffinity('@litfamily/litcodex', 'litcodex'), true);
  assert.equal(nameAffinity('egova-urbanpro-web', 'egova-im'), true);
  assert.equal(nameAffinity('@zhushanwen/pi-system-prompt', 'taiji'), false);
  assert.equal(nameAffinity('node-utils', 'node-internal'), false);
  const { internalByName } = await import('../../src/engine/scan.js');
  assert.equal(internalByName({ name: 'evilcorp', versionCount: 1 }, 'evilcorp'), false, 'a fresh package named after its payload scope keeps the hard fact');
  assert.equal(internalByName({ name: 'contentflurry', versionCount: 12 }, 'contentflurry'), true);
});

test('monorepo build alias @x/part of a @org/x-* family is internal, not a hard fact (@happyvertical/smrt-products)', async () => {
  const { internalByName } = await import('../../src/engine/scan.js');
  const deps = [['@happyvertical/smrt-core', '0.79.2'], ['@happyvertical/smrt-ui', '0.79.2'], ['express', '^5']];
  assert.equal(internalByName({ name: '@happyvertical/smrt-products', versionCount: 80, dependencies: deps }, 'smrt'), true);
  assert.equal(internalByName({ name: '@happyvertical/smrt-products', versionCount: 80, dependencies: deps.slice(1) }, 'smrt'), false, 'one sibling is not a family');
  assert.equal(internalByName({ name: 'smrt-products', versionCount: 2, dependencies: deps }, 'smrt'), false, 'needs a release history');
  assert.equal(internalByName({ name: 'tailwind-kit', versionCount: 80, dependencies: deps }, 'smrt'), false, 'own name must be in the family');
});

test('imports in JSDoc examples and line comments are not loads (@circle-fin, ai-shield FPs)', () => {
  const src = "/**\n * @example\n * import { isNodeEnvironment } from '@core/utils'\n */\n// require('@evil/commented')\nconst x = require('@real/dep'); // see '@x/y'\n";
  const files = { 'index.js': src };
  const pkg = { paths: () => Object.keys(files), text: p => files[p], has: p => p in files, json: () => null };
  const found = [...scopedImports(pkg, []).keys()];
  assert.deepEqual(found, ['@real/dep']);
  assert.equal(inComment("a; require('@a/b')", 3), false);
});

test('inline block comments before a load do not hide it', () => {
  const at = (src, needle) => inComment(src, src.indexOf(needle));
  assert.equal(at("/**/require('@evil/x')", "require"), false);
  assert.equal(at("/* x */ import('@evil/x')", "import"), false);
  assert.equal(at("const a = '*/*'; require('@evil/x')", "require"), false);
  assert.equal(at("/**\n * import { a } from '@core/utils'\n */", "import"), true);
  assert.equal(at("// require('@evil/x')", "require"), true);
  assert.equal(at('const s="/*"; require(\'@evil/x\')', "require"), false);
  assert.equal(at("const s='a\\'/*'; require('@evil/x')", "require"), false);
});

test('a quoted /* inside a JSDoc block keeps the block a comment (@circle-fin index.cjs:729)', () => {
  const src = "/**\n * Each `dist/*` bundle that depends on\n * @example\n * import { isKitError } from '@core/errors'\n */";
  assert.equal(inComment(src, src.indexOf('import')), true);
});
