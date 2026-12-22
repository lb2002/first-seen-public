// Static pickle analysis: walk the opcodes, never execute. A pickle can import and call any Python function
// on load (torch.load, joblib.load, pickle.load). We list every global it imports and judge it against an allow list.
const OP = {
  MARK: 0x28, STOP: 0x2e, POP: 0x30, POP_MARK: 0x31, DUP: 0x32, FLOAT: 0x46, INT: 0x49, BININT: 0x4a, BININT1: 0x4b,
  LONG: 0x4c, BININT2: 0x4d, NONE: 0x4e, PERSID: 0x50, BINPERSID: 0x51, REDUCE: 0x52, STRING: 0x53, BINSTRING: 0x54,
  SHORT_BINSTRING: 0x55, UNICODE: 0x56, BINUNICODE: 0x58, APPEND: 0x61, BUILD: 0x62, GLOBAL: 0x63, DICT: 0x64,
  EMPTY_DICT: 0x7d, APPENDS: 0x65, GET: 0x67, BINGET: 0x68, INST: 0x69, LONG_BINGET: 0x6a, LIST: 0x6c, EMPTY_LIST: 0x5d,
  OBJ: 0x6f, PUT: 0x70, BINPUT: 0x71, LONG_BINPUT: 0x72, SETITEM: 0x73, TUPLE: 0x74, EMPTY_TUPLE: 0x29, SETITEMS: 0x75,
  BINFLOAT: 0x47, PROTO: 0x80, NEWOBJ: 0x81, EXT1: 0x82, EXT2: 0x83, EXT4: 0x84, TUPLE1: 0x85, TUPLE2: 0x86, TUPLE3: 0x87,
  NEWTRUE: 0x88, NEWFALSE: 0x89, LONG1: 0x8a, LONG4: 0x8b, BINBYTES: 0x42, SHORT_BINBYTES: 0x43, SHORT_BINUNICODE: 0x8c,
  BINUNICODE8: 0x8d, BINBYTES8: 0x8e, EMPTY_SET: 0x8f, ADDITEMS: 0x90, FROZENSET: 0x91, NEWOBJ_EX: 0x92, STACK_GLOBAL: 0x93,
  MEMOIZE: 0x94, FRAME: 0x95, BYTEARRAY8: 0x96, NEXT_BUFFER: 0x97, READONLY_BUFFER: 0x98,
};

// What a normal checkpoint imports (PyTorch, NumPy, scikit-learn, collections). Anything else is reported.
const SAFE = [
  /^torch\._utils\._rebuild_/, /^torch\.(Float|Half|BFloat16|Double|Long|Int|Short|Char|Byte|Bool|ComplexFloat|ComplexDouble|QUInt8|QInt8|QInt32)?Storage$/,
  /^torch\.(storage\._load_from_bytes|_tensor\._rebuild_from_type_v2|Size|device|dtype|float(16|32|64)|bfloat16|int(8|16|32|64)|uint8|bool|nn\.parameter\.Parameter|serialization\._get_layout)$/,
  /^torch\._(C\._nn\.gelu|tensor\._rebuild_from_type)$/, /^torch\.nn\.modules\.[\w.]+$/,
  /^collections\.(OrderedDict|defaultdict|Counter|deque)$/, /^builtins\.(set|frozenset|slice|range|complex|bytearray|dict|list|tuple|int|float|str|bool|object)$/,
  /^__builtin__\.(set|frozenset|slice|object)$/, /^copy_reg\._reconstructor$/, /^copyreg\._reconstructor$/,
  /^numpy\.(core|_core)\.multiarray\.(_reconstruct|scalar)$/, /^numpy\.(ndarray|dtype|float(16|32|64)|int(8|16|32|64)|uint(8|16|32|64)|bool_)$/,
  /^numpy\.random\._pickle\.__randomstate_ctor$/, /^numpy\.core\.numeric\._frombuffer$/, /^_codecs\.encode$/,
  /^sklearn\.[\w.]+$/, /^scipy\.sparse\.[\w.]+$/, /^pandas\.[\w.]+$/, /^datetime\.(datetime|date|timedelta|timezone)$/,
  /^argparse\.Namespace$/, /^pathlib\.(PosixPath|WindowsPath|Path)$/, /^transformers\.[\w.]+$/, /^tokenizers\.[\w.]+$/,
  // training configs and well-known model libraries (training_args.bin, YOLO checkpoints); dangerous names are checked first
  /^(trl|accelerate|peft|diffusers|sentence_transformers|timm|ultralytics|lightning|pytorch_lightning|torchvision|torchaudio|open_clip|speechbrain|pyannote)\.[\w.]+$/,
  /^enum\.(Enum|IntEnum|StrEnum|Flag)$/, /^torch\.(distributed\.[\w.]+|_C\._distributed_c10d\.[\w.]+|backends\.[\w.]+|optim\.[\w.]+)$/,
];
// Imports that run code, touch the system or the network when the file is loaded.
const DANGEROUS = [
  /^(os|posix|nt)\.(system|popen|exec\w*|spawn\w*|remove|unlink|rmdir|fork|kill|putenv|chmod)$/, /^subprocess\./, /^builtins\.(eval|exec|compile|__import__|setattr|open|input|breakpoint)$/,
  /^__builtin__\.(eval|exec|execfile|compile|__import__|open|file)$/, /^(runpy|pty|webbrowser|socket|ctypes|code|commands|marshal|importlib|shutil|sys|platform|pickle|_pickle)\./,
  // cloudpickle/dill only rebuild functions and classes on load (sklearn pipelines with lambdas, Alerro03/convnext-breakhis);
  // what imports a module by name or loads a nested pickle stays dangerous
  /^dill\.(loads?|_dill\.loads?)$/,
  // code and function constructors: a pickle can build a function from raw bytecode and REDUCE-call it during load
  // (no other dangerous import needed), so these stay dangerous like in picklescan
  /^types\.(CodeType|FunctionType|LambdaType|MethodType|ModuleType|new_class|CellType)$/,
  /^cloudpickle(\.cloudpickle(_fast)?)?\.(_make_function|_builtin_type|_make_skeleton_class|_make_skeleton_enum|_make_cell|_make_empty_cell|_function_setstate|_class_setstate|_create_code|_fill_function|_make_dynamic_class|_rehydrate_skeleton_class|_make_code)$/,
  /^dill\._dill\.(_create_function|_create_code|_create_type|_create_cell|_create_lock|_create_rlock|_get_attr|_eval_repr)$/,
  /^(urllib|urllib2|requests|http\.client|httplib|ftplib|smtplib|telnetlib|asyncio|multiprocessing)(\.|$)/, /^_?operator\.(methodcaller|attrgetter)$/,
  // known picklescan bypasses (JFrog/Sonatype 2025, ShadowPickle 2026): modules that run a string or a file as code
  /^(timeit|bdb|pdb|cProfile|profile|trace|doctest|pip|ensurepip|distutils|setuptools|idlelib|zipimport|imp|venv|pydoc|uuid\._get_command_stdout)(\.|$)/,
  /^torch\.(hub\.|load$|serialization\.load$|jit\.load$|_C\._jit|utils\.cpp_extension\.)/, /^numpy\.(load|loadtxt|fromfile)$/,
  /^(posixpath|ntpath|os)\.(expanduser|getenv|environ)$/, /^builtins\.(globals|locals|vars)$/,
];

// cloudpickle.subimport('numpy') / dill._import_module('os'): an import by name. fastai learners use it for ordinary
// modules; the module named in the next string decides (judged as if the pickle imported `<module>.*`).
const IMPORT_BY_NAME = /^(cloudpickle(\.cloudpickle)?\.(subimport|dynamic_subimport)|dill\._dill\._import_module|dill\._dill\._load_type)$/;
// dill._dill._load_type('<name>') returns a builtin type by name. Ordinary dill pickles use it for plain types (G7xHp2Qv/GRAFT,
// 18 Dec: a .ckpt flagged only for this). Only a plain data type (SAFE_TYPE) is not dangerous; the name decides.
const LOAD_TYPE = /^dill\._dill\._load_type$/;
// Allow list, not deny list: dill's reverse typemap also holds AttrGetterType, MethodCallerType, PartialType, ExitType,
// InputType, file and socket types and more, which a deny list keeps missing. Only plain data types are not dangerous.
const SAFE_TYPE = /^(NoneType|EllipsisType|NotImplementedType|(Bool|Int|Long|Float|Complex|Str|Unicode|Bytes|ByteArray|Dict|List|Tuple|Set|FrozenSet|Slice|Range|Xrange|Object|OrderedDict|DefaultDict|Deque|Counter|Decimal|Fraction|Date|DateTime|Time|TimeDelta)Type|NoneType|bool|int|float|complex|str|bytes|bytearray|dict|list|tuple|set|frozenset|slice|range|object)$/;
const DANGEROUS_TYPE = { test: s => !SAFE_TYPE.test(s) };
const DANGEROUS_MODULE = /^(os|posix|nt|subprocess|socket|sys|builtins|__builtin__|ctypes|shutil|runpy|pty|importlib|marshal|code|webbrowser|urllib(\.\w+)*|urllib2|requests|http(\.\w+)*|ftplib|smtplib|telnetlib|asyncio|multiprocessing|pickle|_pickle|dill|timeit|pdb|bdb|pip)$/;

export function classifyGlobal(g) {
  if (IMPORT_BY_NAME.test(g)) return 'unknown';
  if (DANGEROUS.some(r => r.test(g))) return 'dangerous';
  if (SAFE.some(r => r.test(g))) return 'safe';
  return 'unknown';
}

/** Scan one pickle stream (Buffer). Returns {globals:[{name, kind, offset}], ops, error?}. Handles concatenated pickles. */
export function scanPickle(buf, { maxOps = 5e6 } = {}) {
  const globals = []; let ops = 0; let i = 0;
  const strings = []; const memo = new Map(); let lastString = null;
  // Import by name (cloudpickle.subimport, dill._import_module): the module string must be the very next value pushed
  // (memo writes may sit in between). Anything else, or the end of the stream, fails closed as dangerous.
  let byName = null, byNameType = false; // offset of an import-by-name global whose module (or type) string comes next
  const BY_NAME_GLOBAL = Symbol('import-by-name global'), BY_TYPE_GLOBAL = Symbol('load-type-by-name global'); let lastByNameGlobal = false;
  const unresolved = () => { if (byName != null) { globals.push({ name: 'import by name (module not resolvable)', kind: 'dangerous', offset: byName }); byName = null; } };
  const push = s => { strings.push(s); if (strings.length > 8) strings.shift(); lastString = s; lastByNameGlobal = false; if (byName != null) { globals.push(byNameType ? { name: `dill type ${s} (loaded by name)`, kind: DANGEROUS_TYPE.test(s) ? 'dangerous' : 'unknown', offset: byName } : { name: `${s}.* (imported by name)`, kind: DANGEROUS_MODULE.test(s) ? 'dangerous' : 'unknown', offset: byName }); byName = null; } };
  const nonString = () => { lastString = null; lastByNameGlobal = false; unresolved(); };
  const memoValue = () => (lastByNameGlobal ? (byNameType ? BY_TYPE_GLOBAL : BY_NAME_GLOBAL) : lastString);
  const fromMemo = (v, at) => { if (typeof v === 'string') push(v); else if (v === BY_NAME_GLOBAL || v === BY_TYPE_GLOBAL) { nonString(); byName = at; byNameType = v === BY_TYPE_GLOBAL; } else nonString(); };
  const u8 = () => buf[i++]; const u16 = () => { const v = buf.readUInt16LE(i); i += 2; return v; };
  const u32 = () => { const v = buf.readUInt32LE(i); i += 4; return v; };
  const u64 = () => { const v = Number(buf.readBigUInt64LE(i)); i += 8; return v; };
  const line = () => { const j = buf.indexOf(0x0a, i); const s = buf.toString('latin1', i, j < 0 ? buf.length : j); i = j < 0 ? buf.length : j + 1; return s; };
  const take = n => { if (n < 0 || i + n > buf.length) throw new Error('truncated pickle'); const s = buf.subarray(i, i + n); i += n; return s; };
  const add = (name, offset) => { unresolved(); globals.push({ name, kind: classifyGlobal(name), offset }); if (IMPORT_BY_NAME.test(name)) { byName = offset; byNameType = LOAD_TYPE.test(name); lastByNameGlobal = true; } };
  try {
    while (i < buf.length && ops < maxOps) {
      const at = i; const op = u8(); ops++;
      switch (op) {
        case OP.PROTO: u8(); break;
        case OP.FRAME: u64(); break;
        case OP.GLOBAL: case OP.INST: { const mod = line(), name = line(); lastString = null; add(`${mod}.${name}`, at); break; }
        case OP.STACK_GLOBAL: { const name = strings.at(-1), mod = strings.at(-2); lastString = null; add(`${mod ?? '?'}.${name ?? '?'}`, at); strings.length = 0; break; }
        case OP.SHORT_BINUNICODE: push(take(u8()).toString('utf8')); break;
        case OP.BINUNICODE: push(take(u32()).toString('utf8')); break;
        case OP.BINUNICODE8: push(take(u64()).toString('utf8')); break;
        case OP.UNICODE: push(line()); break;
        case OP.SHORT_BINSTRING: push(take(u8()).toString('latin1')); break;
        case OP.BINSTRING: push(take(u32()).toString('latin1')); break;
        case OP.STRING: push(line().replace(/^['"]|['"]$/g, '')); break;
        case OP.MEMOIZE: memo.set(memo.size, memoValue()); break;
        case OP.PUT: memo.set(Number(line()), memoValue()); break;
        case OP.BINPUT: memo.set(u8(), memoValue()); break;
        case OP.LONG_BINPUT: memo.set(u32(), memoValue()); break;
        case OP.GET: fromMemo(memo.get(Number(line())), at); break;
        case OP.BINGET: fromMemo(memo.get(u8()), at); break;
        case OP.LONG_BINGET: fromMemo(memo.get(u32()), at); break;
        case OP.SHORT_BINBYTES: take(u8()); nonString(); break;
        case OP.BINBYTES: take(u32()); nonString(); break;
        case OP.BINBYTES8: case OP.BYTEARRAY8: take(u64()); nonString(); break;
        case OP.BININT: i += 4; nonString(); break;
        case OP.BININT1: i += 1; nonString(); break;
        case OP.BININT2: i += 2; nonString(); break;
        case OP.BINFLOAT: i += 8; nonString(); break;
        case OP.LONG1: take(u8()); nonString(); break;
        case OP.LONG4: take(u32()); nonString(); break;
        case OP.INT: case OP.LONG: case OP.FLOAT: case OP.PERSID: line(); nonString(); break;
        case OP.EXT1: i += 1; add('copyreg.extension', at); break;
        case OP.EXT2: i += 2; add('copyreg.extension', at); break;
        case OP.EXT4: i += 4; add('copyreg.extension', at); break;
        case OP.STOP: nonString(); strings.length = 0; memo.clear(); break; // a second pickle may follow (torch legacy format)
        default:
          if ([OP.MARK, OP.POP, OP.POP_MARK, OP.DUP, OP.NONE, OP.BINPERSID, OP.REDUCE, OP.APPEND, OP.BUILD, OP.DICT, OP.EMPTY_DICT,
            OP.APPENDS, OP.LIST, OP.EMPTY_LIST, OP.OBJ, OP.SETITEM, OP.TUPLE, OP.EMPTY_TUPLE, OP.SETITEMS, OP.NEWOBJ, OP.TUPLE1,
            OP.TUPLE2, OP.TUPLE3, OP.NEWTRUE, OP.NEWFALSE, OP.EMPTY_SET, OP.ADDITEMS, OP.FROZENSET, OP.NEWOBJ_EX, OP.NEXT_BUFFER,
            OP.READONLY_BUFFER].includes(op)) { if (op === OP.MARK) { lastString = null; lastByNameGlobal = false; } else nonString(); break; }
          // Not a pickle opcode: raw tensor data after the stream (legacy torch files) or garbage. Stop here.
          unresolved(); return { globals, ops, stoppedAt: at };
      }
    }
  } catch (e) { unresolved(); return { globals, ops, error: e.message }; }
  unresolved(); return { globals, ops };
}

/** Human-readable lines for the evidence bundle: one line per distinct import. */
export function describe(file, res) {
  const seen = new Map();
  for (const g of res.globals) if (!seen.has(g.name)) seen.set(g.name, g);
  const lines = [`# pickle imports in ${file} (static analysis, never loaded)`];
  for (const g of seen.values()) lines.push(`${g.kind === 'dangerous' ? 'PICKLE_DANGEROUS_IMPORT' : g.kind === 'unknown' ? 'PICKLE_UNKNOWN_IMPORT' : 'pickle_safe_import'} ${g.name} @byte ${g.offset}`);
  if (res.error) lines.push(`# parse stopped: ${res.error}`);
  return lines;
}
