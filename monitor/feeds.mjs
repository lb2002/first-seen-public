// Where new releases come from: the npm replication change feed and the PyPI RSS feeds.
import { revsByName } from './npm-fresh.mjs';
const UA = { 'User-Agent': 'first-seen-monitor/0.1 (security research)' };
export const REPLICATE = 'https://replicate.npmjs.com/registry';

export async function npmCurrentSeq() {
  const r = await fetch(`${REPLICATE}/`, { headers: UA, signal: AbortSignal.timeout(30000) });
  if (!r.ok) throw new Error(`replicate HTTP ${r.status}`);
  return Number((await r.json()).update_seq);
}

/** Changes after `since` (names only since May 2025) and the seq to continue from. Shrinks the page on 5xx. */
export async function npmChanges(since, limit = 1000) {
  let page = limit;
  for (let attempt = 0; attempt < 4; attempt++) {
    try {
      const r = await fetch(`${REPLICATE}/_changes?since=${since}&limit=${page}`, { headers: UA, signal: AbortSignal.timeout(60000) });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const d = await r.json();
      const rows = (d.results || []).filter(x => !x.id.startsWith('_design/') && !x.deleted);
      return { names: [...new Set(rows.map(x => x.id))], revs: revsByName(rows), next: d.results?.length ? Number(d.last_seq) : since };
    } catch (e) { page = Math.max(100, page >> 1); await new Promise(res => setTimeout(res, 2000 * 2 ** attempt)); if (attempt === 3) throw e; }
  }
}

const items = xml => [...xml.matchAll(/<item>([\s\S]*?)<\/item>/g)].map(m => ({ title: /<title>([^<]*)<\/title>/.exec(m[1])?.[1] || '', link: /<link>([^<]*)<\/link>/.exec(m[1])?.[1] || '', pubDate: /<pubDate>([^<]*)<\/pubDate>/.exec(m[1])?.[1] }));

/** Latest PyPI releases [{name, version, published}] from updates.xml and new projects from packages.xml. */
export async function pypiRecent() {
  const out = [];
  for (const feed of ['updates.xml', 'packages.xml']) {
    const r = await fetch(`https://pypi.org/rss/${feed}`, { headers: UA, signal: AbortSignal.timeout(30000) });
    if (!r.ok) continue;
    for (const it of items(await r.text())) {
      const m = /pypi\.org\/project\/([^/]+)\/(?:([^/]+)\/)?/.exec(it.link);
      if (m) out.push({ name: decodeURIComponent(m[1]), version: m[2] ? decodeURIComponent(m[2]) : null, published: it.pubDate ? new Date(it.pubDate).toISOString() : null, newProject: feed === 'packages.xml' });
    }
  }
  return out;
}

/** PyPI XML-RPC changelog: every event since `serial`, gap-free (the RSS feeds hold only ~10 minutes).
 *  Returns releases with an uploaded file [{name, version, at}] and the serial to continue from. */
const rpc = async (method, args = '') => {
  const r = await fetch('https://pypi.org/pypi', { method: 'POST', headers: { ...UA, 'Content-Type': 'text/xml' }, body: `<?xml version="1.0"?><methodCall><methodName>${method}</methodName><params>${args}</params></methodCall>`, signal: AbortSignal.timeout(30000) });
  if (!r.ok) throw new Error(`pypi xmlrpc HTTP ${r.status}`);
  const t = await r.text();
  if (/<fault>/.test(t)) throw new Error('pypi xmlrpc fault: ' + (/<string>([^<]*)<\/string>/.exec(t)?.[1] || '').slice(0, 120));
  return t;
};
export const pypiLastSerial = async () => Number(/<int>(\d+)<\/int>/.exec(await rpc('changelog_last_serial'))[1]);
const unxml = x => x.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, '&');
export function parseChangelog(xml) {
  const events = [];
  for (const m of xml.matchAll(/<value><array><data>\s*((?:<value>(?:<string>[^<]*<\/string>|<int>\d+<\/int>|<nil\/>|<string\/>)<\/value>\s*){5})<\/data><\/array><\/value>/g)) {
    const v = [...m[1].matchAll(/<value>(?:<string>([^<]*)<\/string>|<int>(\d+)<\/int>|<nil\/>|<string\/>)<\/value>/g)].map(x => x[1] !== undefined ? unxml(x[1]) : x[2] !== undefined ? Number(x[2]) : null);
    events.push({ name: v[0], version: v[1], at: v[2] ? new Date(v[2] * 1000).toISOString() : null, action: v[3] || '', serial: v[4] });
  }
  return events;
}
export async function pypiChangelog(since) {
  // One quick retry: most failures are a single reset connection, and the RSS fallback is slower and gappy.
  const call = () => rpc('changelog_since_serial', `<param><value><int>${since}</int></value></param>`);
  const xml = await call().catch(async () => { await new Promise(r => setTimeout(r, 2000)); return call(); });
  const events = parseChangelog(xml);
  const releases = new Map();
  for (const e of events) if (e.version && /^add .* file /.test(e.action)) releases.set(`${e.name}@${e.version}`, { name: e.name, version: e.version, at: e.at });
  return { releases: [...releases.values()], next: events.reduce((m, e) => Math.max(m, e.serial || 0), since), events: events.length };
}

const getJson = async (url, extra) => { const r = await fetch(url, { headers: extra ? { ...UA, ...extra } : UA, signal: AbortSignal.timeout(30000) }); if (!r.ok) throw new Error(`HTTP ${r.status} for ${url}`); return r.json(); };

/** Newest releases on crates.io, RubyGems, Open VSX and Hugging Face: [{eco, name, version, isNew}]. Each source fails alone. */
/** Files that run code or reach a model as instructions when a Hugging Face repo is loaded. */
export const hfRisky = files => files.some(f => /\.(bin|pt|pth|ckpt|pkl|pickle|joblib|dat|data|gguf|nemo|h5|keras|npy|npz|py|jinja)$/i.test(f) || /(^|\/)Modelfile$/.test(f));
const hfHeaders = () => (process.env.HF_TOKEN ? { authorization: `Bearer ${process.env.HF_TOKEN}` } : {});
export async function extraRecent(ecos = ['crates', 'rubygems', 'openvsx', 'huggingface'], { hfLimit = Number(process.env.HF_FEED_LIMIT) || 200 } = {}) {
  const out = [], errors = [];
  const src = {
    crates: async () => {
      const d = await getJson('https://crates.io/api/v1/summary');
      for (const c of d.new_crates || []) out.push({ eco: 'crates', name: c.name, version: c.newest_version, isNew: true });
      for (const c of d.just_updated || []) out.push({ eco: 'crates', name: c.name, version: c.newest_version, isNew: false });
    },
    rubygems: async () => {
      for (const [f, isNew] of [['latest', true], ['just_updated', false]]) for (const g of await getJson(`https://rubygems.org/api/v1/activity/${f}.json`)) out.push({ eco: 'rubygems', name: g.name, version: g.version, isNew });
    },
    openvsx: async () => {
      const d = await getJson('https://open-vsx.org/api/-/search?sortBy=timestamp&sortOrder=desc&size=50');
      for (const e of d.extensions || []) out.push({ eco: 'openvsx', name: `${e.namespace}.${e.name}`, version: e.version, isNew: false });
    },
    huggingface: async () => {
      // Commits, not creations: half of all new repos get their weights more than a minute after they are created
      // (p50 63 s, p90 50 min, 18 Dec sample of 1,000), and a template can be armed days later (Mir2k, Nov 2026).
      // A creation feed scanned the empty repo once and never again. One entry per commit sha; only repos with
      // files that run or instruct on load (hfRisky), so safetensors-only uploads cost nothing.
      const url = `https://huggingface.co/api/models?sort=lastModified&direction=-1&limit=${hfLimit}&expand[]=sha&expand[]=createdAt&expand[]=lastModified&expand[]=siblings`;
      for (const m of await getJson(url, hfHeaders())) {
        if (!m.sha || !hfRisky((m.siblings || []).map(s => s.rfilename))) continue;
        out.push({ eco: 'huggingface', name: m.id, version: m.sha, isNew: Date.now() - new Date(m.createdAt) < 7 * 864e5, at: m.lastModified });
      }
    },
  };
  await Promise.all(ecos.filter(e => src[e]).map(e => src[e]().catch(err => errors.push(`${e}: ${err.message}`))));
  const seen = new Set();
  return { releases: out.filter(r => { const k = `${r.eco}:${r.name}@${r.version}`; if (seen.has(k)) return false; seen.add(k); return true; }), errors };
}

/** crates.io: one page of /api/v1/crates?sort=recent-updates -> releases (newest_version = the version published last,
 *  not the highest one). isNew: the crate itself is less than a day old (new names are where crates malware lives). */
export function parseCratesPage(doc, now = Date.now()) {
  return (doc?.crates || []).filter(c => c?.name && c.newest_version).map(c => ({
    eco: 'crates', name: c.name, version: c.newest_version, at: c.updated_at,
    isNew: !!c.created_at && now - Date.parse(c.created_at) < 24 * 3600e3,
  }));
}

/** crates.io: every crate updated since `since` (ISO), newest first, gap-free up to maxPages x 100 crates.
 *  The /summary feed holds only the last 10 updates: at ~7 publishes a minute a 120 s poll missed ~43% of them
 *  (simulated on 6,000 updates, 17/18 Dec). crates.io's crawler policy allows 1 request/s, so pages are 1.1 s apart.
 *  gap: true when even the last page did not reach back to `since`. */
export async function cratesRecent(since, { maxPages = 5, headers = UA, now = Date.now() } = {}) {
  const out = [];
  const sinceMs = since ? Date.parse(since) : now - 15 * 60e3;
  for (let page = 1; page <= maxPages; page++) {
    if (page > 1) await new Promise(r => setTimeout(r, 1100));
    const url = `https://crates.io/api/v1/crates?sort=recent-updates&per_page=100&page=${page}`;
    // one retry: 36 of ~150 polls on 18 Dec failed with a bare "fetch failed" (connection reset), the next poll worked
    const doc = await getJson(url, headers).catch(async e => { if (!/fetch failed|ECONNRESET|socket hang up|EAI_AGAIN/i.test(String(e?.message) + String(e?.cause?.code || ''))) throw e; await new Promise(r => setTimeout(r, 2000)); return getJson(url, headers); });
    const rows = parseCratesPage(doc, now);
    out.push(...rows);
    const oldest = rows.length ? Date.parse(rows.at(-1).at) : -Infinity;
    if (rows.length < 100 || oldest <= sinceMs) return { releases: out.filter(r => Date.parse(r.at) > sinceMs), gap: false };
  }
  return { releases: out, gap: true };
}

/** RubyGems: every version created in [from, to] (gap-free; the activity feeds hold only the last 50). 30 per page. */
export async function rubygemsTimeframe(from, to, { maxPages = 40 } = {}) {
  const out = [];
  for (let page = 1; page <= maxPages; page++) {
    const r = await fetch(`https://rubygems.org/api/v1/timeframe_versions.json?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}&page=${page}`, { headers: UA, signal: AbortSignal.timeout(30000) });
    if (!r.ok) throw new Error(`rubygems timeframe HTTP ${r.status}`);
    const a = await r.json();
    for (const v of a) out.push({ eco: 'rubygems', name: v.name, version: v.number, isNew: (v.downloads ?? 0) < 1000, at: v.version_created_at || v.created_at });
    if (a.length < 30) break;
  }
  return out;
}
