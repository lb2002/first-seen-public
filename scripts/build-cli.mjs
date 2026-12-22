#!/usr/bin/env node
// Builds the standalone npm package "first-seen" (CLI + agent guard) into dist-cli/: engine + CLI only, one dependency (fflate).
// Works on Windows, macOS and Linux. Publish (maintainer only): node scripts/build-cli.mjs && cd dist-cli && npm publish --access public
import { rmSync, mkdirSync, cpSync, writeFileSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join, dirname } from 'node:path';
const root = join(dirname(fileURLToPath(import.meta.url)), '..'), out = join(root, 'dist-cli');
const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
rmSync(out, { recursive: true, force: true });
for (const d of ['bin', 'monitor', 'src']) mkdirSync(join(out, d), { recursive: true });
cpSync(join(root, 'src/engine'), join(out, 'src/engine'), { recursive: true });
for (const f of ['monitor/llama.mjs', 'bin/first-seen.mjs', 'bin/agent-guard.mjs', 'LICENSE']) cpSync(join(root, f), join(out, f));
writeFileSync(join(out, 'package.json'), JSON.stringify({
  name: 'first-seen', version: pkg.version,
  description: 'Check npm, PyPI, crates, RubyGems, Open VSX and Hugging Face packages for new malware before you install them. Same engine as the First Seen Jira/Bitbucket apps.',
  bin: { 'first-seen': 'bin/first-seen.mjs', 'first-seen-agent-guard': 'bin/agent-guard.mjs' },
  type: 'module', engines: { node: '>=22' }, license: 'MIT',
  repository: { type: 'git', url: 'git+https://github.com/lb2002/first-seen-public.git' },
  homepage: 'https://lb2002.github.io/first-seen-ledger/',
  keywords: ['security', 'malware', 'supply-chain', 'npm', 'pypi', 'install-guard', 'claude-code', 'agents'],
  dependencies: { fflate: pkg.dependencies.fflate },
}, null, 2) + '\n');
writeFileSync(join(out, 'README.md'), `# first-seen

Checks packages for new malware before you install them. Same engine as the First Seen apps for Jira and Bitbucket; it also uses the public feed of confirmed finds (https://lb2002.github.io/first-seen-ledger/).

\`\`\`sh
npx first-seen                               # in a project folder: checks its lockfile / requirements / Cargo / Gemfile
npx first-seen npm install some-package      # checks it and every new dependency first, then installs; stops on block, asks on warn
npx first-seen pip install some-package
npx first-seen package-lock.json requirements.txt
npx first-seen --ollama qwen3:8b npm:brand-new-pkg   # AI review on your own machine (Ollama)
\`\`\`

For coding agents (Claude Code), a PreToolUse hook checks every install the agent runs:

\`\`\`json
{ "hooks": { "PreToolUse": [ { "matcher": "Bash", "hooks": [ { "type": "command", "command": "npx -y -p first-seen first-seen-agent-guard" } ] } ] } }
\`\`\`

No setup and no account: packages the local checks find suspicious get an AI review (Claude) from the hosted First Seen check; \`--offline\` keeps everything local. Exit code: 0 pass, 1 warn, 2 block, 3 error. Only package names and versions leave your machine (registry, OSV, public feed, hosted check); scopes mapped to a private registry in .npmrc are never sent to the hosted check. Only the packages you name are checked, not their dependencies; check the lockfile afterwards. MIT.
`);
console.log('dist-cli ready:', out);
