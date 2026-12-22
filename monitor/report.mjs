#!/usr/bin/env node
// OSV report drafts for ossf/malicious-packages. Nothing is sent automatically: a human reviews each draft.
//   node monitor/report.mjs list               pending drafts
//   node monitor/report.mjs show <file>        print one draft
//   node monitor/report.mjs approve <file>     move to approved/ (submitted later as a PR after review)
//   node monitor/report.mjs reject <file>      move to rejected/ (false positive, kept for the eval)
import { mkdirSync, writeFileSync, readdirSync, renameSync, readFileSync, existsSync } from 'node:fs';
import { join, dirname, basename } from 'node:path';
import { redact } from '../src/forge/redact.js';

// OSV ecosystem names, registry URLs and ossf/malicious-packages folders per First Seen ecosystem.
export const OSV_ECO = { npm: 'npm', pypi: 'PyPI', crates: 'crates.io', rubygems: 'RubyGems' };
export const OSV_DIR = { npm: 'npm', pypi: 'pypi', crates: 'crates.io', rubygems: 'rubygems' };
const enc = n => n.split("/").map(p => encodeURIComponent(p).replace(/^%40/, "@")).join("/");
export const packageUrl = (eco, name) => ({ npm: `https://www.npmjs.com/package/${enc(name)}`, pypi: `https://pypi.org/project/${encodeURIComponent(name)}/`, crates: `https://crates.io/crates/${encodeURIComponent(name)}`, rubygems: `https://rubygems.org/gems/${encodeURIComponent(name)}` })[eco];

// What the static check (no model) saw, in plain words. Only facts the rules established; no category guesses
// ("installs a backdoor") that the evidence does not show.
const COLLECT_TEXT = { env_dump: 'environment variables', py_env_dump: 'environment variables', secret_paths: 'credential files', host_fingerprint: 'host details (user, host name, directories)' };
const SEND_TEXT = { network_call: 'over the network', py_network: 'over the network', exfil_service: 'to an exfiltration service', raw_ip_url: 'to a raw IP address', hex_dns_label: 'encoded in DNS lookups', hardcoded_channel: 'to a hard-coded chat channel (for example a Telegram bot)', encoded_url: 'to an obfuscated URL' };
const RULE_TEXT = { env_dump: 'reads all environment variables', py_env_dump: 'reads all environment variables', secret_paths: 'reads credential files', host_fingerprint: 'collects host details', network_call: 'network request', py_network: 'network request', exfil_service: 'sends data to an exfiltration service', raw_ip_url: 'contacts a raw IP address', hex_dns_label: 'encodes data in DNS lookups', hardcoded_channel: 'hard-coded chat channel (e.g. Telegram bot)', encoded_url: 'obfuscated URL', known_ioc: 'contacts a server listed in an earlier OSV malware advisory' };
const SEND_RULES = new Set(['network_call', 'py_network', 'exfil_service', 'raw_ip_url', 'hardcoded_channel', 'encoded_url']);
export function behaviour(g) {
  if (!g?.ok) return '';
  if (g.collect?.length && g.send?.length) return `Code in \`${g.path}\`${g.install ? ', which runs at install time,' : ''} collects ${[...new Set(g.collect.map(x => COLLECT_TEXT[x] || x))].join(' and ')} and sends them ${[...new Set(g.send.map(x => SEND_TEXT[x] || x))].join(' and ')}.`;
  if (g.strong?.length) return `\`${g.path}\` runs at install time and matches: ${g.strong.join(', ')}.`;
  if (g.fact) return `Registry check: ${g.fact}.`;
  return '';
}

// Attacker credentials in IOCs or evidence (Telegram bot tokens, webhooks, keys) are masked: a public report must not
// republish a working token.
export function osvDraft(f) { return redact(osvDraftRaw(f)); }
function osvDraftRaw(f) {
  const eco = OSV_ECO[f.eco] || 'npm';
  const ev = (f.evidence || []).slice(0, 8).map(e => `- \`${e.path}\` lines ${e.from ?? e.line_start}-${e.to ?? e.line_end}: ${e.why}`).join('\n');
  // Static rule hits (no model) in the files that run at install time or that the models cited: every line a rule matched,
  // so the report shows all behaviours (env dump, DB writes, exfil channel), not only what the judge's excerpt cited.
  const files = new Set([...(f.installFiles || []), ...(f.evidence || []).map(e => e.path)]);
  const hits = (f.ruleHits || []).filter(h => files.has(h.path));
  const seen = new Set(), st = [];
  for (const h of hits) { const k = `${h.path}:${h.line}:${h.rule}`; if (seen.has(k) || st.length >= 10) continue; seen.add(k); st.push(`- \`${h.path}\` line ${h.line}: ${RULE_TEXT[h.rule] || h.rule.replace(/_/g, ' ')}`); }
  const iocs = [...new Set([...(f.iocs || []).filter(i => ['url', 'domain', 'ip', 'webhook'].includes(i.type)).map(i => i.value),
    ...hits.filter(h => SEND_RULES.has(h.rule)).flatMap(h => String(h.snippet || '').match(/https?:\/\/[^\s'"`)<>\]]+/g) || [])])].slice(0, 12);
  const trig = f.trigger && f.trigger !== 'none' ? (f.trigger === 'install' ? ' that runs at install time' : ` that runs on ${f.trigger}`) : '';
  const pkgUrl = packageUrl(f.eco, f.name);
  return {
    modified: new Date().toISOString(), published: new Date().toISOString(), schema_version: '1.5.0',
    summary: `Malicious code in ${f.name} (${eco})`,
    details: [
      `${f.name}@${f.version} contains malicious code${trig}.`,
      behaviour(f.gate),
      f.summary ? `Analysis: ${f.summary}` : '',
      ev ? `Evidence:\n${ev}` : '',
      st.length ? `Static findings (no model):\n${st.join('\n')}` : '',
      f.digest ? `First detected by First Seen at ${f.at}. The detection was committed to the public First Seen ledger before this report (sha256 ${f.digest}).` : `First detected by First Seen at ${f.at}.`,
    ].filter(Boolean).join('\n\n'),
    affected: [{ package: { ecosystem: eco, name: f.name }, versions: [f.version] }],
    credits: [{ name: 'First Seen', contact: ['https://github.com/lb2002/first-seen-ledger'], type: 'FINDER' }],
    references: [
      ...(pkgUrl ? [{ type: 'PACKAGE', url: pkgUrl }] : []),
      { type: 'EVIDENCE', url: f.batch ? `https://github.com/lb2002/first-seen-ledger/blob/main/${f.batch}` : 'https://github.com/lb2002/first-seen-ledger' },
    ],
    database_specific: iocs.length ? { iocs: { urls: iocs.filter(x => /^https?:/.test(x)), domains: iocs.filter(x => !/^https?:/.test(x) && !/^\d+\.\d+\.\d+\.\d+$/.test(x)), ips: iocs.filter(x => /^\d+\.\d+\.\d+\.\d+$/.test(x)) } } : undefined,
  };
}

export function writeDraft(dataDir, f) {
  const dir = join(dataDir, 'reports', 'pending', OSV_DIR[f.eco] || f.eco, f.name);
  mkdirSync(dir, { recursive: true });
  const path = join(dir, `MAL-0000-first-seen-${f.name.replace(/[^a-zA-Z0-9.-]/g, '_')}-${f.version}.json`);
  if (!existsSync(path)) writeFileSync(path, JSON.stringify(osvDraft(f), null, 2) + '\n');
  return path;
}

function walk(d) { if (!existsSync(d)) return []; return readdirSync(d, { withFileTypes: true }).flatMap(e => e.isDirectory() ? walk(join(d, e.name)) : [join(d, e.name)]); }

if (import.meta.url === `file://${process.argv[1]}`) {
  const data = process.env.DATA_DIR || join(dirname(new URL(import.meta.url).pathname), 'data');
  const [cmd, file] = process.argv.slice(2);
  const pending = join(data, 'reports', 'pending');
  if (cmd === 'list' || !cmd) for (const f of walk(pending)) { const j = JSON.parse(readFileSync(f, 'utf8')); console.log(f.replace(pending + '/', ''), '|', j.details.split('\n')[0]); }
  else if (cmd === 'show') console.log(readFileSync(join(pending, file), 'utf8'));
  else if (cmd === 'approve' || cmd === 'reject') { const to = join(data, 'reports', cmd === 'approve' ? 'approved' : 'rejected', file); mkdirSync(dirname(to), { recursive: true }); renameSync(join(pending, file), to); console.log(`${cmd}d`, basename(to)); }
}
