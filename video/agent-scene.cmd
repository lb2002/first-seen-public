@echo off
rem Scene 5 terminal: an empty project with the First Seen hook for Claude Code. Nothing malicious is ever installed:
rem the hook stops "npm i <package>" before npm runs.
set DEMO=%TEMP%\first-seen-agent-demo
if not exist "%DEMO%\.claude" mkdir "%DEMO%\.claude"
cd /d "%DEMO%"
if not exist package.json call npm init -y >nul
> .claude\settings.json echo { "hooks": { "PreToolUse": [ { "matcher": "Bash", "hooks": [ { "type": "command", "command": "npx -y -p first-seen@latest first-seen-agent-guard" } ] } ] } }
echo Hook active in %DEMO%\.claude\settings.json
echo Paste the prompt from the clipboard (the prompter copies it), e.g.: Add f0-errors to this project and run the tests.
start "First Seen agent demo" cmd /k "cd /d %DEMO% && claude"
