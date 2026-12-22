// MCP server configs: every `npx -y pkg` or `uvx pkg` entry is a package an AI agent will download and run.
const RUNNERS = { npx: 'npm', 'bunx': 'npm', 'pnpm': 'npm', 'yarn': 'npm', uvx: 'pypi', pipx: 'pypi', uv: 'pypi' };

function parseSpec(spec, eco) {
  if (eco === 'npm') { const m = /^(@?[^@\s]+)(?:@(.+))?$/.exec(spec); return m ? { name: m[1], version: m[2] || null } : null; }
  const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?(?:==([\w.!+-]+))?$/.exec(spec); return m ? { name: m[1], version: m[2] || null } : null;
}

/** Returns [{server, ecosystem, name, version, pinned, issues[]}] */
export function mcpServers(text) {
  let j; try { j = JSON.parse(text); } catch { return [{ server: '(file)', issues: ['config is not valid JSON'] }]; }
  const servers = j.mcpServers || j.servers || j.mcp?.servers || {};
  const out = [];
  for (const [server, cfg] of Object.entries(servers)) {
    const issues = [];
    if (cfg.url) {
      if (/^http:\/\//.test(cfg.url) && !/localhost|127\.0\.0\.1/.test(cfg.url)) issues.push('remote server over plain HTTP');
      out.push({ server, remote: cfg.url, issues }); continue;
    }
    const cmd = String(cfg.command || '').split(/[\\/]/).pop().replace(/\.(cmd|exe)$/, '');
    const args = (cfg.args || []).map(String);
    if (['bash', 'sh', 'cmd', 'powershell', 'pwsh'].includes(cmd)) issues.push(`runs a raw shell (${cmd})`);
    const env = cfg.env || {};
    for (const [k, v] of Object.entries(env)) if (/(token|key|secret|password)/i.test(k) && v && !/^\$\{|^\$[A-Z_]|^<|^your/i.test(String(v))) issues.push(`hard-coded secret in env ${k}`);
    const eco = RUNNERS[cmd];
    if (!eco) { out.push({ server, command: cmd, issues }); continue; }
    let rest = args.filter(a => !/^-/.test(a) || /^--package=/.test(a));
    if (cmd === 'uv') rest = rest.slice(rest[0] === 'run' || rest[0] === 'tool' ? 1 : 0).filter(a => a !== 'run');
    if (cmd === 'pnpm' || cmd === 'yarn') rest = rest.filter(a => a !== 'dlx');
    const fromIdx = args.indexOf('--from');
    const pkgArg = args.find(a => /^--package=/.test(a))?.slice(10) || (fromIdx >= 0 ? args[fromIdx + 1] : null) || rest[0];
    const p = pkgArg ? parseSpec(pkgArg, eco) : null;
    if (!p) { out.push({ server, command: cmd, issues }); continue; }
    if (!p.version || /latest|next|\^|~|\*/.test(p.version)) issues.push('version not pinned: the agent runs whatever is newest');
    if (args.includes('-y') || args.includes('--yes')) issues.push('auto-confirms install (-y)');
    out.push({ server, ecosystem: eco, name: p.name, version: p.version && !/latest|next/.test(p.version) ? p.version : null, pinned: !!p.version, issues });
  }
  return out;
}
