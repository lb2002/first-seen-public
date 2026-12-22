// Name resembles a popular package (ported from Gatekeeper's typosquat.py).
import npmPopular from '../data/npm-popular.json' with { type: 'json' };
import pypiPopular from '../data/pypi-popular.json' with { type: 'json' };
import cratesPopular from '../data/crates-popular.json' with { type: 'json' };
import rubygemsPopular from '../data/rubygems-popular.json' with { type: 'json' };
import openvsxPopular from '../data/openvsx-popular.json' with { type: 'json' };

const HOMO = { '0': 'o', '1': 'l', '3': 'e', '5': 's' };
const MIN = 5;
/** How each registry compares names (crates.io: '_' == '-', case-insensitive; Open VSX ids are case-insensitive). */
export function popularKey(eco, name) {
  const n = String(name || '');
  if (eco === 'pypi' || eco === 'openvsx') return n.toLowerCase();
  if (eco === 'crates') return n.toLowerCase().replace(/_/g, '-');
  return n;
}
export const POPULAR = {
  npm: new Set(npmPopular), pypi: new Set(pypiPopular.map(n => n.toLowerCase())),
  crates: new Set(cratesPopular.map(n => popularKey('crates', n))), rubygems: new Set(rubygemsPopular), openvsx: new Set(openvsxPopular.map(n => n.toLowerCase())),
};

export function dl(a, b, max = 3) {
  if (Math.abs(a.length - b.length) > max) return max + 1;
  let prev2 = null, prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    for (let j = 1; j <= b.length; j++) {
      cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      if (prev2 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) cur[j] = Math.min(cur[j], prev2[j - 2] + 1);
    }
    if (Math.min(...cur) > max) return max + 1;
    prev2 = prev; prev = cur;
  }
  return prev[b.length];
}
const base = n => n.split('/').pop().toLowerCase();
const canon = n => base(n).replace(/[-_.]/g, '').replace(/[0135]/g, c => HOMO[c]);

const index = {};
function idx(eco) {
  if (index[eco]) return index[eco];
  const byLen = new Map(), canonical = new Map();
  for (const t of POPULAR[eco]) {
    if (t.startsWith('@')) continue;
    const l = t.toLowerCase(); if (l.length < MIN) continue;
    if (!canonical.has(canon(l))) canonical.set(canon(l), l);
    if (!byLen.has(l.length)) byLen.set(l.length, []);
    byLen.get(l.length).push(l);
  }
  return (index[eco] = { byLen, canonical });
}

/** Returns the popular name this one imitates, or null. */
export function typosquatTarget(name, eco = 'npm') {
  const pop = POPULAR[eco];
  if (!pop) return null;
  const n = eco === 'pypi' ? name.toLowerCase().replace(/[_.]/g, '-') : eco === 'crates' ? popularKey('crates', name) : name.toLowerCase();
  if (pop.has(n)) return null;
  // Open VSX: the GlassWorm pattern is a known extension name under a look-alike publisher namespace.
  if (eco === 'openvsx' && n.includes('.')) {
    const [ns, ...rest] = n.split('.'); const ext = rest.join('.');
    for (const p of pop) {
      const [pns, ...prest] = p.split('.'); const pext = prest.join('.');
      if (pext === ext && pns !== ns && (dl(ns, pns, 2) <= 2 || ns.includes(pns) || pns.includes(ns))) return p;
    }
  }
  const { byLen, canonical } = idx(eco);
  const b = base(n);
  // A scoped npm name owns its namespace: @swishapp/react or @accounter/server imitate nothing (backtest: 4 live false alarms).
  // Only the scope itself can impersonate (checked below).
  const scoped = eco === 'npm' && n.startsWith('@');
  const c = scoped ? null : canonical.get(canon(b));
  if (c && c !== b) return c;
  for (let len = b.length - 2; !scoped && len <= b.length + 2; len++) {
    for (const t of byLen.get(len) || []) {
      const limit = t.length < 9 ? 1 : 2;
      if (t !== b && dl(b, t, limit) <= limit) return t;
    }
  }
  // scope impersonation: @types-node/x, @angu1ar/core
  if (eco === 'npm' && n.startsWith('@')) {
    const scope = n.slice(1).split('/')[0];
    for (const p of pop) if (p.startsWith('@')) {
      const s = p.slice(1).split('/')[0];
      if (s !== scope && s.length >= 4 && dl(scope, s, 1) <= 1) return p;
    }
  }
  return null;
}

// Open VS Code extensions that borrow a famous extension's brand: "GitlensPro.*", "gitlens-turbo-pro",
// "peacock-professional-edition", a publisher one letter off ("eamodas" for eamodio). Backtest (DataDog Open VSX
// malware): 9 of 122 cases; 600 recent/top Open VSX extensions: 1 hit (git-graph-plus). A routing signal, not a fact.
const VSX_BRANDS = { gitlens: 'eamodio', errorlens: 'usernamehw', volar: 'vue', pylance: 'ms-python', codelldb: 'vadimcn', basedpyright: 'detachhead', liveserver: 'ritwickdey', gitgraph: 'mhutchie', peacock: 'johnpapa', tailwindcss: 'bradlc', thunderclient: 'rangav', roocline: 'rooveterinaryinc', claudedev: 'saoudrizwan', amazonq: 'amazonwebservices', materialicon: 'pkief', dracula: 'dracula-theme|dracula-theme-pro', darcula: 'rokoroku', csharp: 'ms-dotnettools|muhammad-sammy', reactnative: 'msjsdiag' };
// Brands that are also ordinary words in publisher names (csharpier): only a decorated extension name counts.
const NAME_ONLY = new Set(['csharp']);
const VSX_DECOR = /(?:^|[-_ ])(?:pro|ultra|turbo|premium|plus|enhanced|professional|monocharged)(?:$|[-_ ])/i;
const GENERIC_PUBS = /^(?:github|redhat|golang|prisma|svelte|vitest|ms-[a-z-]+|vscjava|graphql|hashicorp|continue|openai|anthropic|editorconfig|firefox-devtools|shopify|vscodevim|rust-lang|llvm-vs-code-extensions|vscode-icons-team|dracula-theme)$/;
export function vsxImpersonation(id, displayName = '') {
  const pop = POPULAR.openvsx; if (!pop || !id.includes('.')) return null;
  const [ns0, ...rest] = id.split('.'); const ns = ns0.toLowerCase(), ext = rest.join('.').toLowerCase(), dn = (displayName || '').toLowerCase();
  if (pop.has(id.toLowerCase())) return null;
  const flat = s => s.replace(/[^a-z0-9]/g, '');
  for (const [brand, owner] of Object.entries(VSX_BRANDS)) {
    const owners = owner.split('|'); if (owners.includes(ns)) continue;
    if (!NAME_ONLY.has(brand) && flat(ns).includes(brand)) return `${owners[0]}'s ${brand} (in the publisher name)`;
    // Copies re-published as "<brand>-vscode" / "Official X" / "X App" (Vsceue.volar-vscode, codevsce.codelddb-vscode, ovixcodes.basedpyright-vscode)
    if ((flat(ext).includes(brand) || flat(dn).includes(brand)) && (VSX_DECOR.test(ext) || VSX_DECOR.test(dn) || /pro$/.test(ns) || (!NAME_ONLY.has(brand) && (/(?:^|-)(?:vscode|vsce|app)$/.test(ext) || /\b(?:official|app)\b/.test(dn))))) return `${owners[0]}'s ${brand} (a "pro" copy)`;
  }
  for (const p of new Set([...pop].map(x => x.split('.')[0]))) {
    if (p.length < 6 || GENERIC_PUBS.test(p) || ns === p) continue;
    if (dl(ns, p, 2) <= 2 || (ns.length > p.length && ns.includes(p.slice(1)))) return `publisher ${p} (look-alike namespace)`;
  }
  return null;
}
