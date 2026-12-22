#!/usr/bin/env node
// First Seen demo video: scene runner. Linus only speaks.
//
// Two windows open:
//   * the STAGE (Chrome, 1920x1080, its own profile in video/.profile): this is what OBS records.
//   * the PROMPTER (small window, put it on the second screen): speaker text for the current scene,
//     what happens next, and the controls. Space / → = next step, ← = run the current step again,
//     S = skip to the next scene, C = hide/show the caption, Q = quit.
// Every step drives the stage: open a page, scroll to a line and highlight it, show a caption, zoom,
// or a slide (video/slides/*.html). Steps marked "by hand" (typing in Rovo, the terminal scene) copy
// the text to the clipboard and tell you what to do.
//
//   node video/scenes.mjs --login      first time: opens Bitbucket and Atlassian, sign in by hand, then Q
//   node video/scenes.mjs              run all scenes
//   node video/scenes.mjs --from 4     start at scene 4
//   node video/scenes.mjs --list       print the shotlist and exit
// URLs live in video/config.json. Nothing here types passwords, tokens or keys.
import { chromium } from 'playwright';
import { readFileSync } from 'node:fs';
import { execSync } from 'node:child_process';
import { join, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const cfg = JSON.parse(readFileSync(process.env.FS_CONFIG || join(here, 'config.json'), 'utf8'));
const args = process.argv.slice(2);
const slide = n => pathToFileURL(join(here, 'slides', n)).href;

// Live numbers from the public feed, so the speaker text never carries a stale count.
let live = { scanned: cfg.liveScanned || '[N]', confirmed: '[N]', campPkgs: '[N]', campVersions: '[N]', campMedian: '[N]', campMaxLead: '[N]', sinceConfirmed: '[N]', sinceRetracted: '[N]', medianPublic: '[N]', exSecs: '[N]', exLead: '[N]' };
try {
  const j = await (await fetch('https://raw.githubusercontent.com/lb2002/first-seen-ledger/main/feed.json', { signal: AbortSignal.timeout(8000) })).json();
  live = { scanned: (cfg.liveScanned || j.stats.scanned).toLocaleString('en-US'), confirmed: j.stats.confirmed };
  // The "PyPI · 18 Dec" card on the finds page: same grouping as its campaigns() (PyPI flags, a new group after a 12 h gap,
  // the group that starts on 18 Dec; it runs into 19 Dec) and the same median, so caption and card agree on screen.
  const py = (j.revealed || []).filter(r => r.ecosystem === 'pypi' && r.flagged_at).sort((a, b) => String(a.flagged_at).localeCompare(String(b.flagged_at)));
  const groups = []; let cur = [];
  for (const r of py) { if (cur.length && Date.parse(r.flagged_at) - Date.parse(cur[cur.length - 1].flagged_at) > 12 * 3600e3) { groups.push(cur); cur = []; } cur.push(r); }
  if (cur.length) groups.push(cur);
  const camp = groups.find(g => g[0].flagged_at.startsWith('2026-12-18')) || [];
  const secs = camp.filter(r => r.uploaded_at).map(r => (Date.parse(r.flagged_at) - Date.parse(r.uploaded_at)) / 1000).filter(x => x >= 0).sort((a, b) => a - b);
  const leads = camp.map(r => r.lead_hours_public).filter(x => typeof x === 'number' && x > 0);
  const sdr = j.stats.sinceDecisionRule || {};
  if (camp.length) {
    live.campPkgs = new Set(camp.map(r => r.name)).size; live.campVersions = camp.length;
    live.campMedian = secs.length ? Math.round(secs[Math.floor((secs.length - 1) / 2)]) : '[N]';
    live.campMaxLead = leads.length ? Math.max(...leads).toFixed(1) : '[N]';
  }
  live.sinceConfirmed = sdr.confirmed ?? '[N]'; live.sinceRetracted = sdr.retracted ?? '[N]';
  live.medianPublic = j.stats.medianLeadHoursPublic ?? '[N]';
  // Spoken example: py-eth-wallet 1.0.0 (PyPI wallet stealer, 18 Dec): upload -> flag, and flag -> public advisory.
  const ex = (j.revealed || []).find(r => r.ecosystem === 'pypi' && r.name === 'py-eth-wallet' && r.version === '1.0.0');
  if (ex && ex.uploaded_at && ex.osv_public_at) {
    live.exSecs = Math.round((Date.parse(ex.flagged_at) - Date.parse(ex.uploaded_at)) / 1000);
    const m = Math.round((Date.parse(ex.osv_public_at) - Date.parse(ex.flagged_at)) / 60000);
    live.exLead = `${Math.floor(m / 60)} hour${Math.floor(m / 60) === 1 ? '' : 's'} ${m % 60} minutes`;
  }
} catch { /* offline: placeholders stay */ }
// Scene 4: a release from the last minutes. Without freshPackage in config.json, take the newest PyPI upload
// right now (the panel accepts "pypi:name==version" in the package field).
let fresh = cfg.freshPackage || '[fresh package]', freshAge = '[X minutes]';
if (!cfg.freshPackage) try {
  const x = await (await fetch('https://pypi.org/rss/updates.xml', { signal: AbortSignal.timeout(8000) })).text();
  const m = /<item>\s*<title>([^<\s]+) ([^<\s]+)<\/title>[\s\S]*?<pubDate>([^<]+)<\/pubDate>/.exec(x);
  if (m) {
    fresh = `pypi:${m[1]}==${m[2]}`;
    const min = Math.max(1, Math.round((Date.now() - Date.parse(m[3])) / 60000));
    freshAge = min < 120 ? `${min} minute${min === 1 ? '' : 's'}` : `${Math.round(min / 60)} hours`;
  }
} catch { /* offline: placeholders stay */ }

// Shotlist, from the video doc "First Seen: Demo-Video Skript und Shotlist" (honest wording, 17 Dec).
const SCENES = [
  { title: '1. Cold open: blocked before it lands', time: '0:00–0:30',
    say: 'Your team adds new dependencies every day, and now your AI coding agents do too. This pull request adds one, and it cannot be merged, because that dependency is malware: on install, it sends details about your machine to an attacker. No advisory. No CVE. Nobody warned First Seen. It downloaded the package, read the code, and locked the merge button. Here are the exact lines.',
    note: 'The real block has to be on screen in the first 30 seconds (jury feedback 19 Dec). Demo PR first-seen-demo #9 adds npm f0-errors 3.1.0 (still on npm; not in OSV at 19 Dec 10:40 UTC; it collects hostname, user, home dir, DNS servers and POSTs them to an ngrok host). Re-check OSV right before recording: if it has an advisory now, the comment says "Known malware" and the words "no public advisory" must go. Switch the Atlassian account language to English first (id.atlassian.com > Account preferences), or the merge dialog and sidebar are German.',
    steps: [
      { do: 'goto', url: cfg.bitbucketPr, what: 'Open the demo pull request' },
      { do: 'focus', text: ['First Seen dependency check'], zoom: 1.15, caption: 'Merge locked: First Seen found malware in this pull request', what: 'Highlight the failed "First Seen dependency check" in the sidebar' },
      { do: 'manual', what: 'BY HAND: click the yellow Merge button. The dialog says the merge is not possible because the First Seen check failed, and its Merge button is grey. Hold 2 s, then click CANCEL (never the merge button).' },
      { do: 'focus', text: ['First Seen: Block', 'First Seen'], zoom: 1.0, caption: null, what: 'Highlight the red First Seen comment' },
      { do: 'focus', text: ['index.js:24', 'index.js:8'], zoom: 1.25, caption: 'No public advisory yet. First Seen read the code.', what: 'Slow zoom on the cited line (index.js:24 POSTs host data to ngrok)' },
    ] },
  { title: '2. Problem and audience', time: '0:30–1:05',
    say: 'Advisory-based scanners only know what is already published. New malware steals secrets minutes after upload; the advisory comes hours later, or never: the package in that pull request has been on npm since May 2025 without one. In that window your CI and your AI coding agents install it. First Seen closes it for teams on Bitbucket and Jira, and proves it: every new flag is signed by two independent timestamp authorities before the package is even named, and every withdrawn flag stays on the public record. Don\'t trust our numbers. Check them.',
    note: 'Proof beat moved up to scene 2 (innovation jury 19 Dec: the proof is the new part, lead with it). Keep the wording: TSA signing (DigiCert + Sectigo) for flags since 17 Dec 17:00 UTC, not Bitcoin, and not "every detection ever" for older finds; on screen this is the problem slide, so no numbers are spoken here.',
    steps: [{ do: 'goto', url: slide('problem.html'), caption: null, what: 'Timeline slide (animates by itself)' }] },
  { title: '3. Bitbucket end to end', time: '1:05–1:50',
    say: 'Here is the whole flow. A developer adds a dependency, an MCP server config and a GitHub Action. First Seen checks all three in the merge check. It downloads the real package, runs static rules and our triage, and asks Claude through Forge LLM for a verdict with line-level evidence. The model has to cite the exact code, and our code checks every citation before it can block anything. The developer removes the package, and the merge goes through. No Pipelines minutes, no extra account, no API key of your own: it lives where the pull request lives.',
    steps: [
      { do: 'goto', url: cfg.bitbucketPr + '/diff', what: 'PR diff: package.json line, .mcp.json, workflow' },
      { do: 'focus', text: ['package.json'], what: 'Highlight package.json in the diff' },
      { do: 'goto', url: cfg.bitbucketPr, what: 'Back to the PR overview' },
      { do: 'focus', text: ['actions/checkout@v4', '.mcp.json'], caption: 'Package · MCP config · GitHub Action: one check', what: 'The PR comment: f0-errors (package.json), MCP server (.mcp.json), actions/checkout + setup-node (.github/workflows/ci.yml)' },
      { do: 'focus', text: ['Every quoted line was checked', 'index.js:8'], zoom: 1.2, caption: 'Every quoted line is verified by code, not by the model.', what: 'Zoom on the quoted lines' },
      { do: 'manual', what: 'BY HAND (or cut): in Bitbucket open Source > branch SEC-1-support-bot-agent > package.json > Edit, delete the "f0-errors" line, Commit. Wait for the green check (cut the wait, mark it "sped up"), then merge.' },
    ] },
  { title: '4. Jira with a package from today', time: '1:50–2:15',
    say: `In Jira, the issue shows the supply-chain result of every linked pull request. And this is not a scripted demo: here is a package that was published ${freshAge} ago. First Seen fetches it and judges it live. It covers npm, PyPI, crates.io, RubyGems, VS Code extensions and even Hugging Face models.`,
    steps: [
      { do: 'goto', url: cfg.jiraIssue, what: 'Jira issue linked to the PR' },
      { do: 'focus', text: ['First Seen'], what: 'Highlight the First Seen panel' },
      { do: 'clip', text: fresh, what: `BY HAND: click the package field under "Check a package before you add it", paste (${fresh} is on the clipboard), click Check` },
      { do: 'caption', text: `Published ${freshAge} ago. Checked live.`, what: 'Caption while the result appears (the age is from when the script started: restart it right before this scene, or edit it in the cut)' },
    ] },
  { title: '5. Rovo and the coding-agent guard', time: '2:15–2:50',
    say: 'Security teams can just ask Rovo what was blocked and turn it into an issue. And because AI agents now install dependencies on their own, First Seen is also an MCP server. Before the agent installs anything, First Seen checks it, with one line of setup or through MCP, and here the install never happens. It even catches packages that try to turn the agent itself into the weapon.',
    steps: [
      { do: 'goto', url: cfg.rovo, what: 'Rovo chat on the demo site (open the chat panel if it is closed)' },
      { do: 'clip', text: 'What did First Seen block this week?', what: 'BY HAND: paste into Rovo chat, Enter' },
      { do: 'clip', text: 'Create a security issue for the first one in project SEC.', what: 'BY HAND: paste, Enter, wait for the new issue link' },
      { do: 'manual', what: 'Switch OBS to the terminal. In the window opened by video\\agent-scene.cmd, Claude Code is running with the First Seen hook. Paste the prompt (it is on the clipboard after the next step).' },
      { do: 'clip', text: `Add ${cfg.demoPackage} to this project and run the tests.`, what: 'BY HAND: paste into Claude Code. The hook stops "npm i" before anything is installed.' },
    ] },
  { title: '6. Live monitor and proof', time: '2:50–3:25',
    say: `A monitor reads new releases on six registries, ${live.scanned} so far, and ${live.confirmed} of its flags are now independently confirmed. Where we can measure it, the flag came a median of ${live.medianPublic} hours before the public advisory. Take py-eth-wallet, a PyPI wallet stealer: flagged ${live.exSecs} seconds after upload, timestamped by DigiCert and Sectigo, and the public advisory came ${live.exLead} later. Since our current rule went live: ${live.sinceConfirmed} confirmed${live.sinceRetracted === 0 ? ', none withdrawn' : ''}. Every flag stays a salted hash until an advisory confirms it.`,
    note: 'Do not say Bitcoin proves we were first: Bitcoin anchoring comes hours later. The RFC 3161 stamps (DigiCert, Sectigo) prove the early time (pyhrev200 on). The numbers come from the live feed when the script starts (19 Dec 12:52 UTC: 85 confirmed, median 1.4 h before the PUBLIC advisory = stats.medianLeadHoursPublic; vs OSV "published" only about 1 h, secondary; 54 of 54 since the rule, 0 withdrawn; py-eth-wallet 1.0.0 flagged 30 s after upload, TSA batch 13:48 UTC, public advisory 1 h 52 min after the flag). OSV credits Amazon Inspector and kam193 for these advisories, not us: the finds we also reported to OpenSSF (stats.reportsFiledByUs: 10 at 12:52 UTC) never "became advisories through us", and only #1978 was fully automatic, so never say it reports everything it finds. Coverage is uneven (coordinator, 12:45 UTC: PyPI 48/60, crates 5/5, RubyGems 0/2, npm 1/53): never claim npm detection numbers in the video. "none withdrawn" is only spoken while stats.sinceDecisionRule.retracted is 0.',
    steps: [
      { do: 'goto', url: cfg.jiraAdmin, what: 'Jira admin page: scanned releases and findings (check: no keys visible!)' },
      { do: 'click', text: ['Live network'], what: 'Open the Live network tab' },
      { do: 'focus', text: ['Head start', 'releases read since'], caption: 'Every confirmed flag, with its head start on the public advisory', what: 'Live network table: flagged time, advisory, head start (public / OpenSSF analysis)' },
      { do: 'goto', url: cfg.findsPage, what: 'Public finds page' },
      { do: 'focus', text: ['PyPI · 18 Dec', 'Campaigns caught'], caption: `PyPI campaign from 18 Dec: ${live.campPkgs} packages, ${live.campVersions} versions, median ${live.campMedian} s after upload`, what: 'Campaigns caught card "PyPI · 18 Dec" (wallet stealers and others, runs into 19 Dec; advisories credited to Amazon Inspector + kam193, not us)' },
      { do: 'focus', text: ['py-eth-wallet', 'pyhrev200'], caption: `py-eth-wallet 1.0.0: flagged ${live.exSecs} s after upload, public advisory ${live.exLead} later`, what: 'py-eth-wallet 1.0.0 row (18 Dec, PyPI wallet stealer, MAL-2026-22048): upload 13:44:50, flagged 13:45:21, TSA batch 13:48, public 15:37 UTC' },
      { do: 'goto', url: cfg.ossfPr, caption: 'Its first report to OpenSSF filed on its own', what: 'The first PR the monitor opened on its own (ossf/malicious-packages #1978, pysyshelper201, 2 min after upload). So far it is the only fully automatic report (ossf allows 4 open PRs per outside contributor): do not say "it reports everything".' },
    ] },
  { title: '7. How it works, close', time: '3:25–3:50',
    say: 'Static rules first, Claude only where it matters, and code that checks every line the model cites. Free and MIT-licensed. Other tools ask you to trust their detection times; First Seen lets you check ours. Advisories tell you what is known, once it is known. First Seen reads the code, stops it at the merge button, and proves when it saw it.',
    steps: [{ do: 'goto', url: slide('pipeline.html'), caption: null, what: 'Pipeline slide, logo, "Free · MIT"' }] },
];

if (args.includes('--list')) {
  for (const s of SCENES) { console.log(`\n${s.title} (${s.time})\n  SAY: ${s.say}`); for (const st of s.steps) console.log(`  - ${st.what}`); }
  process.exit(0);
}

// FS_BROWSER_CHANNEL='' uses Playwright's own Chromium; FS_AUTOPLAY=<dir> runs every step headless and saves a screenshot per step (smoke test).
const CHANNEL = (process.env.FS_BROWSER_CHANNEL ?? 'chrome') || undefined, AUTOPLAY = process.env.FS_AUTOPLAY, HEADLESS = !!AUTOPLAY;
const profile = join(here, '.profile');
const stage = await chromium.launchPersistentContext(profile, {
  channel: CHANNEL, headless: HEADLESS, viewport: HEADLESS ? { width: 1920, height: 1080 } : null,
  args: ['--window-size=1920,1080', '--window-position=0,0', '--hide-crash-restore-bubble', '--disable-infobars'],
  ignoreDefaultArgs: ['--enable-automation'],
});
const page = stage.pages()[0] || await stage.newPage();

if (args.includes('--login')) {
  await page.goto('https://id.atlassian.com/login');
  const p2 = await stage.newPage(); await p2.goto('https://bitbucket.org/account/signin/');
  console.log('Sign in to Atlassian and Bitbucket in the two tabs (also open the demo site once). Close the window when done.');
  await new Promise(r => stage.on('close', r));
  process.exit(0);
}

// ---- stage helpers (all run inside the recorded page) ----
const CAPTION_JS = text => {
  window.__fsCap = text;
  const put = () => {
    let d = document.getElementById('__fs_cap');
    if (!window.__fsCap) { d?.remove(); return; }
    if (!d) { d = document.createElement('div'); d.id = '__fs_cap'; document.documentElement.appendChild(d); }
    d.style.cssText = 'position:fixed;left:50%;bottom:64px;transform:translateX(-50%);z-index:2147483647;background:rgba(11,18,32,.92);color:#fff;font:600 34px "Segoe UI",system-ui,sans-serif;padding:18px 34px;border-radius:14px;box-shadow:0 10px 40px rgba(0,0,0,.45);pointer-events:none;max-width:80vw;text-align:center;opacity:1;transition:opacity .4s';
    if (d.textContent !== window.__fsCap) d.textContent = window.__fsCap;
  };
  put(); clearInterval(window.__fsCapT); window.__fsCapT = setInterval(put, 500); // SPAs re-render the DOM
};

let caption = null, captionsOn = true;
const setCaption = async t => { caption = t; await page.evaluate(CAPTION_JS, captionsOn ? t : null).catch(() => {}); };
const clip = t => {
  try {
    if (process.platform === 'win32') execSync('clip', { input: t });
    else if (process.platform === 'darwin') execSync('pbcopy', { input: t });
    else execSync('xclip -selection clipboard', { input: t });
    return true;
  } catch { return false; }
};

const HIGHLIGHT_ONE = (el, zoom) => {
  document.querySelectorAll('[data-fs-hl]').forEach(x => { x.style.outline = x.dataset.fsHl; delete x.dataset.fsHl; });
  el.dataset.fsHl = el.style.outline || '';
  el.style.outline = '4px solid #e5484d'; el.style.outlineOffset = '4px'; el.style.borderRadius ||= '4px';
  const b = document.body;
  b.style.transition = 'transform 2.5s ease-in-out';
  if (zoom && zoom !== 1) {
    const r = el.getBoundingClientRect();
    b.style.transformOrigin = `${r.left + r.width / 2 + scrollX}px ${r.top + r.height / 2 + scrollY}px`;
    b.style.transform = `scale(${zoom})`;
  } else b.style.transform = '';
};

async function findText(texts, { wait = 15000 } = {}) {
  const until = Date.now() + wait;
  do {
    for (const t of [].concat(texts)) for (const f of page.frames()) {
      const loc = f.getByText(t, { exact: false }).first();
      if (await loc.isVisible().catch(() => false)) return loc;
    }
    await page.waitForTimeout(500);
  } while (Date.now() < until);
  return null;
}

async function run(step) {
  switch (step.do) {
    case 'goto':
      await page.goto(step.url, { waitUntil: 'domcontentloaded', timeout: 45000 });
      await page.waitForLoadState('networkidle', { timeout: 8000 }).catch(() => {});
      break;
    case 'focus': {
      // Jira panels and the admin page are Forge apps inside iframes: search every frame.
      const hit = await findText(step.text);
      if (!hit) return `not found on the page: ${[].concat(step.text).join(' / ')} (scroll by hand)`;
      await hit.scrollIntoViewIfNeeded({ timeout: 5000 }).catch(() => {});
      await hit.evaluate((el, z) => {
        const box = el.getBoundingClientRect();
        window.scrollBy({ top: box.top - innerHeight * 0.35, behavior: 'smooth' });
      }, null).catch(() => {});
      await page.waitForTimeout(700);
      // Evaluate in the element's own frame (a handle cannot cross frames).
      await hit.evaluate(HIGHLIGHT_ONE, step.zoom || 1).catch(() => {});
      break;
    }
    case 'click': {
      const hit = await findText(step.text);
      if (!hit) return `not found on the page: ${[].concat(step.text).join(' / ')} (click it by hand)`;
      await hit.click({ timeout: 5000 }).catch(() => {});
      await page.waitForTimeout(1500);
      break;
    }
    case 'caption': break;
    case 'clip': if (!clip(step.text)) return 'clipboard not available: type it by hand'; break;
    case 'manual': break;
  }
  if ('caption' in step) await setCaption(step.caption);
  else if (step.do === 'caption') await setCaption(step.text);
  else if (step.do === 'goto') await setCaption(null);
  return null;
}

// ---- prompter: a separate, unrecorded window ----
const pb = await chromium.launch({ channel: CHANNEL, headless: HEADLESS, args: ['--window-size=900,760', `--window-position=${process.env.FS_PROMPTER_X ?? 1940},40`] });
const prompter = await (await pb.newContext({ viewport: null })).newPage();
const fromArg = args.includes('--from') ? Number(args[args.indexOf('--from') + 1]) : 1;
let si = Math.min(SCENES.length - 1, Math.max(0, (fromArg || 1) - 1)), st = -1; // st = index of the step that last ran
let resolveKey;
await prompter.exposeFunction('fsKey', k => resolveKey?.(k));
await prompter.setContent(`<!doctype html><title>First Seen prompter</title><style>
body{margin:0;background:#111;color:#eee;font:20px "Segoe UI",system-ui,sans-serif;padding:22px}
h1{font-size:26px;margin:0 0 4px}.t{color:#9ab;font-size:18px;margin-bottom:14px}
.say{font-size:27px;line-height:1.45;background:#1c1c1c;border-left:6px solid #6b4fd8;padding:14px 18px;border-radius:6px}
.note{color:#ffb86b;font-size:17px;margin-top:10px}
ol{font-size:18px;color:#bbb;padding-left:26px}li.done{color:#5a5}li.cur{color:#fff;font-weight:700}
.msg{color:#ff6b6f;font-size:18px;min-height:24px}.keys{color:#777;font-size:15px;margin-top:8px}
</style><h1 id=h></h1><div class=t id=t></div><div class=say id=say></div><div class=note id=note></div><ol id=steps></ol><div class=msg id=msg></div>
<div class=keys>Space / → next step · ← repeat step · S next scene · C caption on/off · Q quit</div>
<script>addEventListener('keydown',e=>{const k={' ':'next',ArrowRight:'next',ArrowLeft:'again',s:'scene',S:'scene',c:'cap',C:'cap',q:'quit',Q:'quit'}[e.key];if(k){e.preventDefault();fsKey(k)}})</script>`);
const render = msg => prompter.evaluate(([s, st, msg]) => {
  document.getElementById('h').textContent = s.title; document.getElementById('t').textContent = `target ${s.time}`;
  document.getElementById('say').textContent = s.say; document.getElementById('note').textContent = s.note || '';
  document.getElementById('steps').innerHTML = s.steps.map((x, i) => `<li class="${i < st ? 'done' : i === st ? 'cur' : ''}">${x.what.replace(/</g, '&lt;')}</li>`).join('');
  document.getElementById('msg').textContent = msg || '';
}, [SCENES[si], st, msg]).catch(() => {});

await page.goto('about:blank');
await render('Press Space to run the first step. Start the OBS recording first.');
for (let n = 0; ; n++) {
  if (AUTOPLAY && si === SCENES.length - 1 && st + 1 >= SCENES[si].steps.length) break;
  const k = AUTOPLAY ? 'next' : await new Promise(r => { resolveKey = r; });
  let msg = '';
  if (k === 'quit') break;
  if (k === 'cap') { captionsOn = !captionsOn; await setCaption(caption); await render(captionsOn ? 'captions on' : 'captions off'); continue; }
  if (k === 'scene') { if (si < SCENES.length - 1) { si++; st = -1; } await render('scene skipped: Space runs its first step'); continue; }
  if (k === 'next') {
    if (st + 1 >= SCENES[si].steps.length) {
      if (si === SCENES.length - 1) { await render('Last step done. Stop OBS, then Q.'); continue; }
      si++; st = -1;
    }
    st++;
  }
  if (st < 0) st = 0;
  await render('running…');
  try { msg = await run(SCENES[si].steps[st]) || ''; } catch (e) { msg = `step failed: ${e.message.split('\n')[0]}`; }
  if (AUTOPLAY) { await page.waitForTimeout(3500); await page.screenshot({ path: join(AUTOPLAY, `s${si + 1}-${st + 1}.png`) }).catch(() => {}); console.log(`${SCENES[si].title} step ${st + 1}: ${msg || 'ok'}`); }
  const last = st + 1 >= SCENES[si].steps.length;
  await render(msg || (last ? (si < SCENES.length - 1 ? `Scene done. Space → ${SCENES[si + 1].title}` : 'Scene done.') : ''));
}
await pb.close(); await stage.close();
