import test from 'node:test';
import assert from 'node:assert/strict';
import { pyBuildFiles } from '../../src/engine/triage/content.js';
const mk = t => ({ text: p => (p === 'pyproject.toml' ? t : null) });
test('in-tree PEP 517 backend and hatch hooks run at pip install (pyhrev99, 16 Dec)', () => {
  assert.deepEqual(pyBuildFiles(mk('[build-system]\nrequires = []\nbuild-backend = "hook"\nbackend-path = ["."]\n')), ['hook.py', 'hook/__init__.py']);
  assert.deepEqual(pyBuildFiles(mk('[build-system]\nbuild-backend = "backend.build:main"\nbackend-path = ["_custom"]\n')), ['_custom/backend/build.py', '_custom/backend/build/__init__.py']);
  assert.deepEqual(pyBuildFiles(mk('[tool.hatch.build.hooks.custom]\npath = "tools/hook.py"\n')), ['tools/hook.py']);
  assert.deepEqual(pyBuildFiles(mk('[tool.hatch.build.hooks.custom]\n')), ['hatch_build.py']);
  assert.deepEqual(pyBuildFiles(mk('[build-system]\nbuild-backend = "setuptools.build_meta"\n')), []);
});
