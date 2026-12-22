# Demo script data

`repo/` is the clean starting state of the Bitbucket demo repository `first-seen-demo`.
DO NOT enable Bitbucket Pipelines on that repository: the demo PRs add real malware as dependencies (only read, never installed).

Demo PR 1 "SUP-42 add WhatsApp channel" (branch feature/SUP-42-whatsapp):
- package.json: add "@corexium/xbails": "0.0.7"   (real npm malware: preinstall hook, loads unreadable private packages, exfil code)
- .mcp.json: { "mcpServers": { "files": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "."] }, "notes": { "command": "npx", "args": ["notes-mcp"], "env": { "NOTES_TOKEN": "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" } } } }
- .github/workflows/ci.yml: add "- uses: tj-actions/changed-files@v44"
Expected: merge blocked, PR comment lists 3 problems with cited lines; Jira SUP-42 panel shows the result.

Demo PR 2: remove the malware dependency, pin the action to a SHA -> merge allowed.
