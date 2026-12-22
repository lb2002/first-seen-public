# First Seen for coding agents

Coding agents (Claude Code, Codex, Devin, Rovo Dev) add dependencies on their own. A typo, a hallucinated package name or a freshly hijacked release gets installed before any human looks. First Seen gives agents two guard rails.

## 1. Hook: check every install the agent runs (no Atlassian site needed)

`bin/agent-guard.mjs` is a Claude Code `PreToolUse` hook. It reads the shell command the agent is about to run, finds `npm/pnpm/yarn/bun install|add` and `pip/uv install` (also inside `cd x && npm i y`), checks the named packages with the First Seen engine and the public feed, and:

- **block** verdict or live-monitor flag: the command is not run; the agent is told why and to pick another package or ask the user (exit 2);
- **warn**: Claude Code asks the user before running it;
- **pass**: nothing happens.

A warning from the local engine gets a second opinion from the hosted First Seen check (Claude review, global daily cap; only the package name and version are sent). If that says block, the install is blocked; if Claude reviewed it and found nothing, it passes. `FIRST_SEEN_ONLINE=0` keeps everything local. Internal names are never sent: a package that is not on the public registry, or whose npm scope your `.npmrc` maps to a private registry (`@scope:registry=`), is only checked locally.

Without a clone: `"command": "npx -y -p first-seen first-seen-agent-guard"`.

```json
// .claude/settings.json
{ "hooks": { "PreToolUse": [ { "matcher": "Bash", "hooks": [ { "type": "command", "command": "node /path/to/first-seen/bin/agent-guard.mjs" } ] } ] } }
```

Example: `cd app && npm i cline@2.3.0 && npm test` is stopped with "npm:cline@2.3.0: Known malware (MAL-2026-1380)".

## 2. MCP: agents ask First Seen before choosing a dependency

The Jira app exposes its Rovo actions through Atlassian's MCP server (`rovo:mcp`): `check-package`, `check-dependencies`, `check-mcp-config` and `check-workflow`. Any agent connected to the Atlassian MCP server can call `check-package` before it edits a manifest, and the Rovo agent can open a Jira issue (`create-security-issue`) to hand a finding to the security team in Jira. Add to the agent's instructions (CLAUDE.md / AGENTS.md):

> Before adding or upgrading a dependency, call the First Seen `check-package` tool. Do not install a package it blocks; for a warning, ask the user.

Both paths use the same engine as the Bitbucket merge check, so a package the agent was stopped from installing is also stopped at merge time.
