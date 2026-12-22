import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
const run = cmd => spawnSync(process.execPath, ['bin/agent-guard.mjs'], { input: JSON.stringify({ tool_name: 'Bash', tool_input: { command: cmd } }), encoding: 'utf8', env: { ...process.env, FIRST_SEEN_ONLINE: '0' } });
test('agent guard ignores commands without package installs (no network)', () => {
  for (const c of ['ls -la', 'npm test', 'npm install', 'pip install -r requirements.txt', 'npm i ./local-dir', 'git commit -m "npm install x"x']) assert.equal(run(c).status, 0, c);
});
