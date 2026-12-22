// Known campaign infrastructure: hosts, IPs and URLs that earlier OSV malicious-package advisories (MAL-*) list as
// indicators. Campaigns re-upload under new names and keep their servers (tronix: the same three mockapi.io projects
// in 68 PyPI packages since April 2025; ttl-cache-py: one workers.dev host in three packages on one night), so a new
// release that names such a host is a hard fact before any model reads it.
// Shared platforms (GitHub, Discord, Dropbox, IP lookups ...) never count as a host; for them only the exact URL path
// from the advisory counts (a Discord webhook with its token, a GitHub repo that serves the payload).
import base from '../data/known-iocs.json' with { type: 'json' };

// Platforms that host both good and bad content: indicators on them are kept only as full URLs (host + path).
const SHARED_EXACT = new Set(`github.com raw.githubusercontent.com raw.github.com gist.github.com gist.githubusercontent.com
objects.githubusercontent.com codeload.github.com api.github.com github.io gitlab.com bitbucket.org pastebin.com paste.ee
cdn.discordapp.com media.discordapp.net discord.com discordapp.com canary.discord.com ptb.discord.com discord.gg
api.telegram.org t.me telegram.org dropbox.com www.dropbox.com dl.dropbox.com dl.dropboxusercontent.com drive.google.com
docs.google.com storage.googleapis.com googleapis.com www.googleapis.com google.com www.google.com api.ipify.org ipify.org
ipinfo.io ip-api.com ifconfig.me icanhazip.com checkip.amazonaws.com api.myip.com httpbin.org transfer.sh file.io
catbox.moe files.catbox.moe gofile.io mega.nz npmjs.com www.npmjs.com registry.npmjs.org npmjs.org pypi.org
files.pythonhosted.org upload.pypi.org rubygems.org crates.io static.crates.io hooks.slack.com slack.com webhook.site
oastify.com interact.sh requestbin.net pipedream.net m.pipedream.net localhost example.com bit.ly tinyurl.com is.gd
cutt.ly youtube.com www.youtube.com twitter.com x.com amazonaws.com s3.amazonaws.com vercel.app workers.dev ngrok.io
ngrok.app ngrok-free.app ngrok-free.dev herokuapp.com onrender.com netlify.app replit.dev replit.app repl.co
pythonanywhere.com glitch.me trycloudflare.com mockapi.io supabase.co firebaseio.com azurewebsites.net
execute-api.us-east-1.amazonaws.com canarytokens.com dnslog.cn oast.fun oast.pro oast.me oast.live oast.site
oast.online burpcollaborator.net icp0.io raw.icp0.io jsdelivr.net cdn.jsdelivr.net unpkg.com huggingface.co
api.github.com objects.githubusercontent.com microsoft.com azure.com cloudflare.com`.split(/\s+/).filter(Boolean));
// Real services that malware abuses but legitimate clients talk to as well (Session messenger seed nodes).
const SHARED_SUFFIX = ['getsession.org', 'github.com', 'githubusercontent.com', 'google.com', 'microsoft.com', 'apple.com',
  'amazon.com', 'cloudflare.com', 'npmjs.org', 'npmjs.com', 'pypi.org', 'telegram.org', 'discord.com',
  // code forges, paste/file drops, link shorteners, chat apps and Web3 gateways that ordinary packages use too
  'codeberg.org', 'gitea.com', 'gitflic.ru', 'sr.ht', 'steamcommunity.com', 'whatsapp.com', 'ntfy.sh', 'rentry.co',
  'pixeldrain.com', 'tmpfiles.org', 'temp.sh', 'jsonkeeper.com', 'jsonkeep.com', 'gg.gg', 'shorturl.at', 'filetransfer.io',
  'safedep.io', 'anonfile.io', 'file.garden', 'urlto.me', 'sendit.sh', 'grabify.link', 'h1.cx', 'archive.org', 'ifttt.com',
  'alchemy.com', 'pinata.cloud', 'injective.network', 'tego.security', 'sentry.io',
  // file drops, JSON bins, counters, mock APIs and community hosts whose service hosts (api., cdn., store4., free.)
  // every client talks to (setup-thread review of #115): never a host indicator, only an exact URL
  'disroot.org', 'counterapi.dev', 'npoint.io', 'nlark.com', 'yuque.com', 'catbox.moe', 'gofile.io', 'tresorit.com',
  'archivete.am', 'lain.la', 'beeceptor.com', 'github.io', 'gitlab.io', 'limbomail.com', 'image2url.com', 'nocodeapi.com',
  'pcloud.com', 'pixeldrain.com', 'file.io', 'transfer.sh', 'uguu.se', 'mediafire.com', 'mega.nz', 'box.com', 'onedrive.com',
  '1drv.ms', 'sharepoint.com', 'wetransfer.com', 'sendspace.com', 'anonfiles.com', 'jsonbin.io', 'jsonstorage.net',
  'requestcatcher.com', 'webhook.site', 'hookbin.com', 'pastebin.com', 'paste.ee', 'hastebin.com', 'ghostbin.com',
  'controlc.com', 'rentry.org', 'dpaste.org', 'termbin.com', 'free-proxies.cloud', 'paste-bin.org', 'adspect.net',
  'eu.org', 'my.id', 'archive.org', 'bitbucket.io', 'googleusercontent.com', 'imgur.com', 'ibb.co', 'postimg.cc',
  'freeimage.host', 'giftedtech.co.ke', 'gifted.co.ke', 'tinyurl.com', 'is.gd', 'rebrand.ly', 'linktr.ee', 'notion.so', 'notion.site', 'medium.com'];
const GENERIC_IPS = new Set(['8.8.8.8', '8.8.4.4', '1.1.1.1', '1.0.0.1', '9.9.9.9', '0.0.0.0', '255.255.255.255', '208.67.222.222']);

export const isShared = h => SHARED_EXACT.has(h) || SHARED_SUFFIX.some(s => h === s || h.endsWith('.' + s));
export function publicIp(ip) {
  const p = ip.split('.').map(Number);
  if (p.length !== 4 || p.some(x => !Number.isInteger(x) || x < 0 || x > 255)) return false;
  if (GENERIC_IPS.has(ip)) return false;
  const [a, b] = p;
  return !(a === 10 || a === 127 || a === 0 || a >= 224 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127));
}
const HOST_OK = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,23}$/;

/** [kind, value] pairs from one OSV advisory: kind 'host' | 'ip' | 'url'. */
export function* iocsFromAdvisory(adv) {
  const io = adv?.database_specific?.iocs;
  if (!io || typeof io !== 'object') return;
  const list = k => [].concat(io[k] || []).map(String);
  for (const d of list('domains')) yield* host(d.trim().toLowerCase().replace(/\.$/, ''));
  for (const ip of list('ips')) { const x = ip.trim(); if (publicIp(x)) yield ['ip', x]; }
  for (const u of list('urls')) yield* url(u.trim());
}
function* host(h) {
  if (/^\d+\.\d+\.\d+\.\d+$/.test(h)) { if (publicIp(h)) yield ['ip', h]; return; }
  if (HOST_OK.test(h) && !isShared(h)) yield ['host', h];
}
function* url(u) {
  let x;
  try { x = new URL(/^[a-z]+:\/\//i.test(u) ? u : `http://${u}`); } catch { return; }
  const h = x.hostname.toLowerCase();
  if (/^\d+\.\d+\.\d+\.\d+$/.test(h)) { if (publicIp(h)) yield ['ip', h]; return; }
  if (!HOST_OK.test(h)) return;
  if (!isShared(h)) { yield ['host', h]; return; }
  // shared platform: the path must name something specific (a repo, a webhook id, an attachment)
  const path = decodeURIComponent(x.pathname).replace(/\/+$/, '');
  if (path.split('/').filter(Boolean).length >= 2 && path.length >= 12) yield ['url', h + path];
}

/** Map "kind\tvalue" -> advisory id  ->  { built, hosts, ips, urls } (value -> first advisory id). */
export function compactIocs(all, built) {
  const out = { built, hosts: {}, ips: {}, urls: {} };
  for (const [k, id] of [...all].sort()) { const [kind, value] = k.split('\t'); out[kind + 's'][value] = id; }
  return out;
}

const HOSTS = new Map(Object.entries(base.hosts || {}));
const IPS = new Map(Object.entries(base.ips || {}));
const URLS = new Map(); // shared host -> [[host+path, id]]
const addUrl = (v, id) => { const h = v.split('/')[0]; if (!URLS.has(h)) URLS.set(h, []); if (!URLS.get(h).some(x => x[0] === v)) URLS.get(h).push([v, id]); };
for (const [v, id] of Object.entries(base.urls || {})) addUrl(v, id);
export const knownIocsBuilt = () => base.built;
export const knownIocCount = () => HOSTS.size + IPS.size + [...URLS.values()].reduce((n, l) => n + l.length, 0);

/** Add indicators found after the bundled list was built (the monitor reads new OSV advisories every hour). */
export function addKnownIocs(entries) {
  let n = 0;
  for (const [kind, value, id] of entries) {
    if (kind === 'host' && !HOSTS.has(value)) { HOSTS.set(value, id); n++; }
    else if (kind === 'ip' && !IPS.has(value)) { IPS.set(value, id); n++; }
    else if (kind === 'url') { const before = knownIocCount(); addUrl(value, id); n += knownIocCount() - before; }
  }
  return n;
}

const HOST_RE = /(?<![\w.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,23})(?![\w-]|\.\w)/gi;
const IP_RE = /(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})(?![\d.]|\.\d)/g;
const B64_URL = /['"`](aHR0c[A-Za-z0-9+/]{8,}={0,2})['"`]/g;
const MAX_TEXT = 4e6;

function hostHit(h) {
  // the host itself or a parent domain from an advisory (api.nirobtest.xyz -> nirobtest.xyz), never a shared platform
  for (let x = h.toLowerCase(); x.includes('.'); x = x.slice(x.indexOf('.') + 1)) {
    if (HOSTS.has(x)) return [x, HOSTS.get(x)];
    if (isShared(x)) return null;
  }
  return null;
}

/** First known indicator in a text: { value, id, index, encoded } or null. */
export function findKnownIoc(text) {
  if (!text || (!HOSTS.size && !IPS.size && !URLS.size)) return null;
  const t = text.length > MAX_TEXT ? text.slice(0, MAX_TEXT) : text;
  for (const m of t.matchAll(HOST_RE)) { const hit = hostHit(m[1]); if (hit) return { value: hit[0], id: hit[1], index: m.index }; }
  if (IPS.size) for (const m of t.matchAll(IP_RE)) if (IPS.has(m[1])) return { value: m[1], id: IPS.get(m[1]), index: m.index };
  for (const [h, list] of URLS) {
    if (!t.includes(h)) continue;
    for (const [v, id] of list) { const i = t.indexOf(v); if (i >= 0) return { value: v, id, index: i }; }
  }
  // base64-wrapped URLs ("aHR0cHM6Ly...") are decoded for the check only
  for (const m of t.matchAll(B64_URL)) {
    let dec = '';
    try { dec = Buffer.from(m[1], 'base64').toString('latin1'); } catch { continue; }
    if (!/^https?:\/\//.test(dec)) continue;
    const r = findKnownIoc(dec.slice(0, 2000));
    if (r) return { ...r, index: m.index, encoded: true };
  }
  return null;
}
