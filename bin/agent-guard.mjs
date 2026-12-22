#!/usr/bin/env node
// First Seen guard for coding agents (Claude Code PreToolUse hook, or any agent that can run a command before a shell call).
// Reads the hook JSON on stdin, finds package installs in the shell command (npm/pnpm/yarn/bun add|install, pip/uv install),
// checks the named packages with the First Seen engine and the public feed, and blocks the command on a block verdict.
// Claude Code: .claude/settings.json ->
//   { "hooks": { "PreToolUse": [ { "matcher": "Bash", "hooks": [ { "type": "command", "command": "npx -y -p first-seen first-seen-agent-guard" } ] } ] } }
// Exit 0 = allow, exit 2 = block (the reason goes to stderr, which Claude Code shows to the model).
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { scanPackage, feedLookup, FEED_URL, networkDecision, netHeadline } from '../src/engine/index.js';

const read = async () => { let s = ''; for await (const c of process.stdin) s += c; return s; };
let input = {};
try { input = JSON.parse(await read() || '{}'); } catch { process.exit(0); }
const command = String(input?.tool_input?.command || '');
if (!command) process.exit(0);

/** Package specs named by install commands anywhere in a shell line (split on && ; | and newlines). */
export function installTargets(line) {
  const out = [];
  for (const part of line.split(/&&|\|\||;|\n|\|/)) {
    const w = part.trim().split(/\s+/).filter(Boolean);
    while (w.length && /^(sudo|env|\w+=\S*|npx|-y)$/.test(w[0])) w.shift();
    const [tool, sub, ...rest] = w;
    if (!tool) continue;
    const py = /^(pip|pip3|uv|python3?)$/.test(tool);
    let args = rest, s = sub;
    if (/^python3?$/.test(tool)) { if (sub !== '-m' || !/^pip3?$/.test(rest[0] || '')) continue; s = rest[1]; args = rest.slice(2); }
    if (tool === 'uv') { if (sub === 'pip') { s = rest[0]; args = rest.slice(1); } else if (sub !== 'add') continue; }
    if (!/^(npm|pnpm|yarn|bun|pip|pip3|uv|python3?)$/.test(tool) || !/^(install|i|add)$/.test(s || '')) continue;
    for (let i = 0; i < args.length; i++) {
      const a = args[i].replace(/^['"]|['"]$/g, '');
      if (a.startsWith('-')) { if (py && /^-(r|c|e|i)$|^--(requirement|constraint|editable|index-url|extra-index-url|target|prefix)$/.test(a)) i++; continue; }
      if (/^[.~/$]|:\/\/|^git[+@]|\.(tgz|tar\.gz|whl|zip)$/.test(a)) continue;
      if (py) { const m = /^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?(?:==([^,;<>=!~\s]+))?/.exec(a); if (m) out.push({ ecosystem: 'pypi', name: m[1], version: m[2] || null }); }
      else { const at = a.lastIndexOf('@'); out.push(at > 0 ? { ecosystem: 'npm', name: a.slice(0, at), version: a.slice(at + 1) } : { ecosystem: 'npm', name: a, version: null }); }
    }
  }
  return out;
}

const CHECK_URL = process.env.FIRST_SEEN_CHECK_URL || 'https://40876ed7-60aa-4523-b5e8-397bf15fd809.hello.atlassian-dev.net/x1/0mhfA3d88BIC00C9ypTyMmcQjO0';
// Never send internal names: a package that is not on the public registry has no version here, and a scope the
// project or user maps to a private registry (.npmrc '@scope:registry=') stays local.
function privateScope(name) {
  if (!name.startsWith('@')) return false;
  const scope = name.split('/')[0];
  for (const f of [path.join(process.cwd(), '.npmrc'), path.join(os.homedir(), '.npmrc')]) {
    try { if (new RegExp(`^\\s*${scope.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}:registry\\s*=`, 'm').test(fs.readFileSync(f, 'utf8'))) return true; } catch { /* no file */ }
  }
  return false;
}
async function hosted(r) {
  if (process.env.FIRST_SEEN_ONLINE === '0' || !r.version) return null;
  if (r.ecosystem === 'npm' && privateScope(r.name)) return null;
  const u = `${CHECK_URL}?op=check&eco=${encodeURIComponent(r.ecosystem)}&name=${encodeURIComponent(r.name)}&version=${encodeURIComponent(r.version)}`;
  const res = await fetch(u, { signal: AbortSignal.timeout(60000) });
  return res.ok ? res.json() : null;
}

const items = installTargets(command);
if (!items.length) process.exit(0);
let feed = null;
try { const r = await fetch(FEED_URL, { signal: AbortSignal.timeout(5000) }); if (r.ok) feed = await r.json(); } catch { /* offline: engine only */ }
const blocked = [], warned = [];
for (const it of items.slice(0, 10)) {
  let r;
  try { r = await scanPackage(it, {}); } catch { continue; }
  const hit = feedLookup(feed, r.ecosystem, r.name, r.version);
  const label = `${r.ecosystem}:${r.name}@${r.version || '?'}`;
  const net = networkDecision(hit);
  if (net === 'block' || r.decision === 'block') blocked.push(`${label}: ${r.decision === 'block' ? r.headline || 'malware' : netHeadline(hit)}`);
  else if (net === 'warn' && r.decision !== 'warn') warned.push(`${label}: ${netHeadline(hit)}`);
  else if (r.decision === 'warn') {
    // Second opinion for warnings only: the hosted First Seen check (Claude review, global daily cap). Only the package
    // name and version leave the machine. FIRST_SEEN_ONLINE=0 keeps everything local.
    const online = await hosted(r).catch(() => null);
    if (online?.decision === 'block') blocked.push(`${label}: ${online.headline || 'malicious'} (First Seen service${online.ai_reviewed ? ', AI-reviewed' : ''})`);
    else if (online?.decision === 'pass' && online.ai_reviewed) continue;
    else warned.push(`${label}: ${(r.signals || []).slice(0, 2).join('; ')}`);
  }
}
if (blocked.length) {
  console.error(`First Seen blocked this install. Do not install these packages; pick a well-known alternative or ask the user.\n- ${blocked.join('\n- ')}`);
  process.exit(2);
}
if (warned.length) console.log(JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'ask', permissionDecisionReason: `First Seen: suspicious package(s), confirm before installing:\n- ${warned.join('\n- ')}` } }));
process.exit(0);
