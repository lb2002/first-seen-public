# Demo video: scene runner

Linus only speaks. `scenes.mjs` drives a Chrome window (the stage, recorded by OBS) through the shotlist of the
video doc and shows the speaker text in a separate prompter window.

1. Double-click `RECORD-first-seen-video.cmd`. The first run installs Playwright (uses the installed Chrome) and
   opens a login window: sign in to Atlassian and Bitbucket by hand, open the Rovo demo site once, close the window.
2. Before scene 5, double-click `agent-scene.cmd`: it opens Claude Code in an empty project with the First Seen hook.
3. OBS: Window Capture on the stage window (1920x1080), second capture on the terminal for scene 5. Start recording.
4. Prompter: Space = next step, ← = repeat step, S = next scene, C = captions on/off, Q = quit.
   Steps marked BY HAND copy text to the clipboard (Rovo prompts, package name, agent prompt): paste and press Enter.

Before recording (19 Dec dry run):
- Switch the Atlassian account language to English (id.atlassian.com > Account preferences > Language). Bitbucket and Jira
  follow it; with German the merge dialog, sidebar and Jira fields are German on screen.
- Re-check npm f0-errors 3.1.0 in OSV (scene 1 says "no public advisory").
- Push a small docs commit to PR 9 (branch SEC-1-support-bot-agent) right before recording, so it is the first card on SEC-1.
- Scene 6 voice-over reads the live feed at start (19 Dec 12:52 UTC: 85 confirmed, median 1.4 h before the public advisory, 54 of 54 since the rule, py-eth-wallet 1.0.0 flagged 30 s after upload and public 1 h 52 min later). Check the prompter shows numbers, not [N]. The caption on the finds page card "PyPI · 18 Dec" (33 packages, 51 versions, median 31 s) uses the same grouping as the card.
- Scene 1 opens the merge dialog BY HAND to show the lock: always leave it with Cancel.

Edit URLs and the fresh package for scene 4 in `config.json`. The scanned count in scene 6 comes live from the public feed.
Slides (`slides/problem.html`, `slides/pipeline.html`) are plain HTML and animate on load.

Honesty: scene 1 only says "No advisory exists yet" when `freshPackage` is set (a flagged package not yet in OSV);
otherwise the caption is "What First Seen said on day one." Scene 6 never claims Bitcoin proves the lead.

Smoke test without a display: `FS_BROWSER_CHANNEL= FS_AUTOPLAY=/tmp/shots node video/scenes.mjs` runs every step
headless and saves a screenshot per step.
