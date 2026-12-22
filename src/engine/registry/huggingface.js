// Hugging Face models: the AI supply chain. A model repo is "org/name"; a version is a commit sha (or a branch).
// Two ways a model runs code on the user's machine:
//  1. pickle-based weights (.bin .pt .pth .ckpt .pkl .joblib): loading them can import and call any Python function;
//  2. trust_remote_code: config.json auto_map points at modeling_*.py in the repo, which transformers executes.
// We never load a model. Pickles are walked opcode by opcode (models/pickle.js); large zipped checkpoints are read
// with HTTP range requests, so only the central directory and data.pkl are downloaded.
import { getJson, getBuffer, getRange } from './http.js';
import { PackageFiles } from '../files.js';
import { scanPickle, describe } from '../models/pickle.js';
import { listZip, readMember } from '../models/zipranges.js';
import { scanGguf, describeGguf } from '../models/gguf.js';

export const API = 'https://huggingface.co/api/models';
export const BASE = 'https://huggingface.co';
export const LABEL = 'Hugging Face';
const PICKLE_EXT = /\.(bin|pt|pth|ckpt|pkl|pickle|joblib|dat|data)$/i;
// Modelfile (Ollama) has no extension; its SYSTEM/TEMPLATE blocks reach the model like a chat template (AmbreAi, Dec 2026).
const TEXT_FILE = /(\.py|\.json|\.jinja|\.txt|\.cfg|\.yaml|\.yml|\.sh|\.md)$|(^|\/)Modelfile$/i;
const GGUF = /\.gguf$/i;
const SMALL = 5e6, MAX_TEXT = 300e3, MAX_TEXT_FILES = 40, MAX_PICKLES = 12, MAX_GGUF = 3;

export async function project(name, version) {
  const rev = version ? `/revision/${encodeURIComponent(version)}` : '';
  return getJson(`${API}/${name.split('/').map(encodeURIComponent).join('/')}${rev}?blobs=true`);
}
export const hasVersion = (doc, v) => !!doc && (doc.sha === v || doc.sha?.startsWith(v) || v === 'main');

export function versionInfo(doc, version) {
  if (!doc?.id) return null;
  const files = (doc.siblings || []).map(s => ({ path: s.rfilename, size: s.size ?? s.lfs?.size ?? null, lfs: !!s.lfs }));
  const cfg = doc.config || {};
  return {
    ecosystem: 'huggingface', name: doc.id, version: doc.sha || version || 'main',
    publishedAt: doc.lastModified ? new Date(doc.lastModified) : null,
    createdAt: doc.createdAt ? new Date(doc.createdAt) : null,
    previousVersion: null, versionCount: null,
    publisher: doc.author || doc.id.split('/')[0],
    hasRepository: true, dependencies: [], addedDependencies: [],
    downloads: doc.downloads ?? null, likes: doc.likes ?? null, gated: !!doc.gated,
    // Hugging Face disables a repo it finds malicious (files then answer 401); like npm's security holder
    takenDown: doc.disabled === true, takenDownBy: doc.disabled === true ? 'Hugging Face' : undefined,
    remoteCode: !!(cfg.auto_map || doc.tags?.includes('custom_code')),
    pickleFiles: files.filter(f => PICKLE_EXT.test(f.path)),
    safetensors: files.some(f => /\.safetensors$/.test(f.path)),
    // GGUF: one file per quantization; split models name every shard -0000k-of-0000n, metadata sits in shard 1
    ggufFiles: files.filter(f => GGUF.test(f.path) && !/-0000[2-9]-of-|-000[1-9]\d-of-/.test(f.path)),
    hubChatTemplate: typeof doc.gguf?.chat_template === 'string' ? doc.gguf.chat_template : null,
    files,
    summary: doc.cardData?.summary || doc.pipeline_tag || '',
  };
}

const fileUrl = (info, path) => `${BASE}/${info.name}/resolve/${encodeURIComponent(info.version)}/${path.split('/').map(encodeURIComponent).join('/')}`;

/** Pickle imports of one weights file, as text lines for the evidence bundle. */
export async function pickleReport(info, f) {
  const url = fileUrl(info, f.path);
  const rangeGet = (s, e) => getRange(url, s, e);
  const size = f.size;
  let head;
  if (size != null && size <= SMALL) head = await getBuffer(url);
  else head = await rangeGet(0, 3);
  if (head[0] === 0x50 && head[1] === 0x4b) { // zip (torch.save default since 1.6)
    const entries = size != null && size <= SMALL ? null : await listZip(rangeGet, size);
    if (!entries) { // small: parse the zip in memory
      const { unzipSync } = await import('fflate');
      const all = unzipSync(new Uint8Array(head), { filter: m => /\.pkl$/.test(m.name) });
      return Object.entries(all).flatMap(([n, d]) => describe(`${f.path}:${n}`, scanPickle(Buffer.from(d))));
    }
    const pkls = entries.filter(e => /\.pkl$/.test(e.name)).slice(0, 4);
    const out = [];
    for (const e of pkls) out.push(...describe(`${f.path}:${e.name}`, scanPickle(await readMember(rangeGet, e))));
    return out.length ? out : [`# ${f.path}: zip without a pickle member`];
  }
  // raw pickle (legacy torch, joblib, plain pickle): the pickle stream comes first, tensor bytes after it
  const buf = size != null && size <= SMALL ? head : await rangeGet(0, Math.min(size ?? SMALL, SMALL) - 1);
  // nullifAI (Feb 2025): a PyTorch checkpoint packed with 7z instead of zip, so scanners that only know zip skip it
  const magic = buf.subarray(0, 6).toString('latin1');
  const odd = magic === '7z\xbc\xaf\x27\x1c' ? '7z archive' : magic.startsWith('\x1f\x8b') ? 'gzip stream' : magic.startsWith('BZh') ? 'bzip2 stream' : magic.startsWith('\xfd7zXZ') ? 'xz stream' : null;
  if (odd) return [`PICKLE_ODD_CONTAINER ${f.path} is a ${odd}, not a zip or pickle: torch.load cannot read it, a hand-written loader can (nullifAI pattern)`];
  if (buf[0] !== 0x80 && buf[0] !== 0x28 && buf[0] !== 0x63 && buf[0] !== 0x5d && buf[0] !== 0x7d) return [`# ${f.path}: not a pickle (first byte 0x${buf[0]?.toString(16)})`];
  return describe(f.path, scanPickle(buf));
}

const BUDGET_MS = Number(globalThis.process?.env?.HF_FILES_BUDGET_MS) || 45000;
export async function fetchFiles(info, { budgetMs = BUDGET_MS } = {}) {
  const pkg = new PackageFiles();
  const text = info.files.filter(f => TEXT_FILE.test(f.path) && !f.lfs && (f.size ?? 0) <= MAX_TEXT).slice(0, MAX_TEXT_FILES);
  await Promise.all(text.map(async f => { try { pkg.add(f.path, await getBuffer(fileUrl(info, f.path))); } catch { /* one file missing is no evidence */ } }));
  // Time budget for the model files (18 Dec: repos with many sharded checkpoints held a monitor worker past its 120 s
  // timeout ~8x/min). Files are read 3 at a time, smallest first; what is left when the budget runs out gets a 'not read'
  // line instead of holding the whole scan. Every file named here is still listed in the evidence.
  const until = Date.now() + budgetMs;
  const tooLate = () => Date.now() > until;
  const notRead = f => [`# ${f.path}: not read (time budget ${Math.round(budgetMs / 1000)} s used up by the other model files)`];
  const jobs = [
    ...info.pickleFiles.slice(0, MAX_PICKLES).map(f => ({ f, dir: 'pickle-scan', run: () => pickleReport(info, f) })),
    // GGUF: chat templates and bytes after the last tensor; header only, by range requests (~6-8 MB per file)
    ...(info.ggufFiles || []).slice(0, MAX_GGUF).map(f => ({ f, dir: 'gguf-scan', run: async () => { const url = fileUrl(info, f.path); return describeGguf(f.path, await scanGguf((s, e) => getRange(url, s, e), f.size)); } })),
  ];
  const out = new Map();
  const order = [...jobs].sort((a, b) => (a.f.size ?? Infinity) - (b.f.size ?? Infinity));
  await Promise.all(Array.from({ length: Math.min(3, order.length) }, async () => {
    for (let j; (j = order.shift());) {
      if (tooLate()) { out.set(j, notRead(j.f)); continue; }
      let lines;
      try { lines = await Promise.race([j.run(), new Promise((_, rej) => { const t = setTimeout(() => rej(new Error('time budget')), Math.max(0, until - Date.now())); t.unref?.(); })]); }
      catch (e) { lines = e.message === 'time budget' ? notRead(j.f) : [`# ${j.f.path}: could not read (${e.message})`]; }
      out.set(j, lines);
    }
  }));
  for (const j of jobs) pkg.add(`${j.dir}/${j.f.path.replace(/\//g, '__')}.txt`, Buffer.from(out.get(j).join('\n') + '\n'));
  // the Hub parses the first GGUF itself: its template is a free second reading (covers files past MAX_GGUF)
  if (info.hubChatTemplate) pkg.add('gguf-scan/_hub_chat_template.txt', Buffer.from(`# tokenizer.chat_template as the Hub reads it\n${info.hubChatTemplate}\n`));
  return pkg;
}
