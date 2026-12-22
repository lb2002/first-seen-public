// Fail-closed checks for import-by-name and code constructors in the static pickle scanner.
import test from 'node:test';
import assert from 'node:assert/strict';
import { scanPickle, classifyGlobal } from '../../src/engine/models/pickle.js';

const b = (...parts) => Buffer.concat(parts.map(p => (typeof p === 'number' ? Buffer.from([p]) : Buffer.isBuffer(p) ? p : Buffer.from(p, 'latin1'))));
const sbu = s => b(0x8c, s.length, s); // SHORT_BINUNICODE
const glob = (m, n) => b(0x63, `${m}\n${n}\n`); // GLOBAL
const kinds = r => r.globals.map(g => `${g.kind}:${g.name}`);
const dangerous = r => r.globals.some(g => g.kind === 'dangerous');

test('code and function constructors are dangerous again', () => {
  for (const g of ['types.CodeType', 'types.FunctionType', 'cloudpickle.cloudpickle._make_function', 'cloudpickle.cloudpickle._builtin_type',
    'cloudpickle.cloudpickle._make_skeleton_class', 'cloudpickle.cloudpickle._make_cell', 'cloudpickle.cloudpickle._function_setstate',
    'dill._dill._create_function', 'dill._dill._create_code']) assert.equal(classifyGlobal(g), 'dangerous', g);
});

test('subimport of an ordinary module stays unknown (fastai)', () => {
  const r = scanPickle(b(0x80, 2, glob('cloudpickle.cloudpickle', 'subimport'), 0x71, 0, sbu('numpy'), 0x71, 1, 0x85, 0x52, 0x2e));
  assert.ok(!dangerous(r), kinds(r).join());
  assert.ok(r.globals.some(g => g.name === 'numpy.* (imported by name)'));
});

test('subimport of os is dangerous', () => {
  const r = scanPickle(b(0x80, 2, glob('cloudpickle', 'subimport'), sbu('os'), 0x85, 0x52, 0x2e));
  assert.ok(dangerous(r));
});

test('protocol 0 shape with MARK before the module string resolves', () => {
  const r = scanPickle(b(glob('cloudpickle', 'subimport'), 'p0\n', 0x28, 'Vnumpy\n', 'p1\n', 0x74, 0x52, 0x2e));
  assert.ok(!dangerous(r), kinds(r).join());
});

test('module name not a plain string next -> dangerous (fail closed)', () => {
  const r = scanPickle(b(0x80, 2, glob('cloudpickle', 'subimport'), 0x4e, 0x85, 0x52, 0x2e)); // NONE instead of a string
  assert.ok(dangerous(r), kinds(r).join());
});

test('stream ends right after the import-by-name global -> dangerous', () => {
  const r = scanPickle(b(0x80, 2, glob('dill._dill', '_import_module')));
  assert.ok(dangerous(r));
});

test('memoized subimport reused via BINGET is re-checked', () => {
  const r = scanPickle(b(0x80, 2, glob('cloudpickle', 'subimport'), 0x71, 0, sbu('numpy'), 0x85, 0x52, 0x30,
    0x68, 0, sbu('os'), 0x85, 0x52, 0x2e));
  assert.ok(dangerous(r), kinds(r).join());
  assert.ok(r.globals.some(g => g.name === 'os.* (imported by name)'));
});

test('memoized subimport reused with a non-string argument -> dangerous', () => {
  const r = scanPickle(b(0x80, 2, glob('cloudpickle', 'subimport'), 0x71, 0, sbu('numpy'), 0x85, 0x52, 0x30,
    0x68, 0, 0x68, 9, 0x85, 0x52, 0x2e));
  assert.ok(dangerous(r), kinds(r).join());
});

test('dill _load_type: a plain type is not dangerous, a code/function type is (G7xHp2Qv/GRAFT)', () => {
  const plain = scanPickle(b(0x80, 2, glob('dill._dill', '_load_type'), 0x71, 0, sbu('NoneType'), 0x85, 0x52, 0x2e));
  assert.ok(!dangerous(plain), kinds(plain).join());
  assert.ok(plain.globals.some(g => g.name === 'dill type NoneType (loaded by name)' && g.kind === 'unknown'));
  for (const t of ['CodeType', 'FunctionType', 'LambdaType', 'CellType', 'ModuleType', 'BuiltinFunctionType'])
    assert.ok(dangerous(scanPickle(b(0x80, 2, glob('dill._dill', '_load_type'), sbu(t), 0x85, 0x52, 0x2e))), t);
  // fail closed: no string next, or stream ends
  assert.ok(dangerous(scanPickle(b(0x80, 2, glob('dill._dill', '_load_type'), 0x4e, 0x85, 0x52, 0x2e))));
  assert.ok(dangerous(scanPickle(b(0x80, 2, glob('dill._dill', '_load_type')))));
  // memoized _load_type reused for CodeType later is re-checked as a type, not as a module
  const memo = scanPickle(b(0x80, 2, glob('dill._dill', '_load_type'), 0x71, 0, sbu('NoneType'), 0x85, 0x52, 0x30, 0x68, 0, sbu('CodeType'), 0x85, 0x52, 0x2e));
  assert.ok(dangerous(memo), kinds(memo).join());
  // _create_type and _create_function stay dangerous on their own
  assert.equal(classifyGlobal('dill._dill._create_type'), 'dangerous');
});

test('dill _load_type is an allow list: operator/partial/exit types stay dangerous', () => {
  for (const t of ['AttrGetterType', 'MethodCallerType', 'PartialType', 'ExitType', 'InputType', 'FileType'])
    assert.ok(dangerous(scanPickle(b(0x80, 2, glob('dill._dill', '_load_type'), sbu(t), 0x85, 0x52, 0x2e))), t);
  for (const t of ['DictType', 'ListType', 'TupleType', 'OrderedDictType'])
    assert.ok(!dangerous(scanPickle(b(0x80, 2, glob('dill._dill', '_load_type'), sbu(t), 0x85, 0x52, 0x2e))), t);
});
