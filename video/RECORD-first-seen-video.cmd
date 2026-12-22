@echo off
rem First Seen demo video: double-click. First run installs Playwright (uses your installed Chrome, no browser download).
cd /d "%~dp0"
set PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1
if not exist node_modules\playwright call npm install --no-audit --no-fund
if not exist .profile (
  echo First time: sign in to Atlassian and Bitbucket in the window that opens, open the Rovo demo site once, then close the window.
  node scenes.mjs --login
)
echo.
echo Stage window = what OBS records (Window Capture: "Chrome" stage window, 1920x1080).
echo Prompter window = your script. Space = next step, S = next scene, C = captions, Q = quit.
node scenes.mjs %*
pause
