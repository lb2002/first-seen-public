# Historical backtest of the static stage (16 Dec 2026)

First Seen decides in three stages: **1. static triage** (registry facts + content rules, milliseconds, free),
**2. local model** on the monitor box, **3. Claude** via Forge LLM. This backtest measures stage 1 on real data,
per ecosystem, with no model calls (no Forge quota used).

## Data

- **Malicious: 899 real samples** from the DataDog *malicious-software-packages-dataset* (one version per package,
  sampled with seed 7): npm 300 malicious packages + 150 **hijacked popular packages** (Shai-Hulud, nx, @mastra,
  @tanstack, ...), PyPI 298 + 29 hijacked (ultralytics, lightning, num2words, mistralai, durabletask, ...),
  122 malicious VS Code extensions. Cases: `test/backtest/malicious-cases.json` (no malware is committed).
- **Benign: 1,084 releases** (`test/benign-backtest.json`, `scripts/build-benign.mjs`): per ecosystem 100 popular
  packages, 100 random releases from the registry's live feed, 100 npm prereleases (canary/next/dev/beta), and the
  26 live false alarms of 16 Dec (storybook, @carbon/themes, @central-icons-solid, @powerhousedao, canaries, ...).
  Every remaining benign hit was reviewed by hand (security scanners with signature tables, Microsoft extensions;
  no malware found).

## What is measured

| metric | meaning |
|---|---|
| **routed** | score >= 4 or a registry fact: the models get to see it (recall ceiling of stages 2-3 in the monitor) |
| **hard fact** | a strong rule where code runs, or a registry fact: allows a block on an *established* package |
| **static warn** | score >= 12: what the Forge app shows when no model can be asked (quota out) |

For malicious sets higher is better, for benign sets lower is better.

## Results (before -> after this change)

| set | n | routed | hard fact | static warn |
|---|---|---|---|---|
| npm/compromised_lib | 150 | 60 % → **83 %** | 41 % → **72 %** | 37 % → **61 %** |
| npm/malicious_intent | 300 | 63 % → **66 %** | 34 % → **37 %** | 31 % → **31 %** |
| openvsx/compromised_lib | 1 | 100 % → **0 %** | 0 % → **0 %** | 0 % → **0 %** |
| openvsx/malicious_intent | 121 | 53 % → **38 %** | 19 % → **16 %** | 13 % → **0 %** |
| pypi/compromised_lib | 29 | 52 % → **76 %** | 52 % → **69 %** | 7 % → **10 %** |
| pypi/malicious_intent | 298 | 87 % → **87 %** | 63 % → **54 %** | 45 % → **49 %** |
| crates/popular | 100 | 3 % → **3 %** | 1 % → **0 %** | 0 % → **0 %** |
| crates/recent | 94 | 4 % → **2 %** | 4 % → **1 %** | 0 % → **0 %** |
| npm/live-fp | 26 | 38 % → **12 %** | 23 % → **0 %** | 8 % → **0 %** |
| npm/popular | 100 | 5 % → **4 %** | 1 % → **0 %** | 0 % → **0 %** |
| npm/prerelease | 100 | 7 % → **6 %** | 1 % → **0 %** | 1 % → **1 %** |
| npm/recent | 100 | 3 % → **2 %** | 2 % → **0 %** | 0 % → **0 %** |
| openvsx/popular | 73 | 47 % → **10 %** | 26 % → **3 %** | 22 % → **0 %** |
| openvsx/recent | 100 | 43 % → **14 %** | 22 % → **1 %** | 15 % → **0 %** |
| pypi/popular | 99 | 5 % → **5 %** | 6 % → **0 %** | 0 % → **0 %** |
| pypi/recent | 100 | 21 % → **19 %** | 17 % → **3 %** | 4 % → **3 %** |
| rubygems/popular | 98 | 15 % → **10 %** | 6 % → **0 %** | 1 % → **1 %** |
| rubygems/recent | 94 | 1 % → **0 %** | 1 % → **0 %** | 0 % → **0 %** |

**All benign (1,084): hard fact 7.9 % -> 0.6 %, static warn 3.6 % -> 0.5 %, routed 13.9 % -> 6.9 %.**
**All malicious (899): routed 68.7 % -> 72.3 %, hard fact 43.4 % -> 46.5 %.**

## What was wrong and what changed

1. **Blind spots (recall).** Code files over 2 MB were dropped and lines over 200k characters skipped, so the 2.3 MB
   obfuscated worm file in @tanstack/vue-router was never read. Now big code files are clipped to 1 MB and long lines
   are scanned up to 200k characters (`oversized_code` is reported).
2. **New hard facts from the misses.** `disguised_binary` (Windows PE saved as `_build.py`, num2words),
   `download_exec` (download + process + temp drop / raw IP / detached, in code that runs on install or import:
   lightning, durabletask, mistralai), `remote_eval` (`eval(r.data)` of a server response, fake-interview loaders;
   8 malware hits, 0 benign).
3. **Compare with the previous release** for established packages that contain something risky: patterns new in this
   release add +4 and are shown to the judge; patterns already in a release >= 14 days older stop being a hard fact.
4. **Noisy hard facts removed by data:** `env_dump`, `injection_phrase`, `rb_env_dump`, `rs_env_dump` were more
   common in benign code than in malware. `pipe_to_shell` / `exfil_service` are hard facts only in install/entry
   code; strong rules in docs/tests/examples and in comment lines don't count; VS Code bundles and vendored
   node_modules don't turn library text into hard facts.
5. **VS Code extensions.** The activation bundle was weighted like an install script (x2), so big benign extensions
   scored higher than malware (static warn 22 % on popular extensions). Now counted once; capability combos inside a
   bundle are ignored; small startup-activated code that spawns processes or uses the network is routed
   (`startup_dropper`). Extensions that are not on Open VSX (Microsoft's own) are no longer "dependency confusion".
6. **Metadata false alarms.** Scoped npm names no longer "typosquat" unscoped ones (@swishapp/react vs preact);
   calendar versions (2026.14.0) and long-lived majors are not the "very high version" pattern; an unpublished sibling
   from the package's own scope is a hint, not a hard fact (@accounter/server alphas).

## Known gaps

- **VS Code extensions remain hard statically** (38 % routed, 16 % hard fact): most are impersonations with
  harmless-looking code. They need the model stage plus publisher/impersonation metadata.
- **npm malicious_intent misses** are mostly tea.xyz spam (auto.js publish loops) and empty placeholder versions
  (only package.json left): no code to detect.
- Registry-time facts (package age, unreadable or brand-new dependencies) cannot be replayed for old samples, so live
  recall is higher than this offline number (the @mastra hijack added the fresh `easy-day-js` dependency).
- crates.io and RubyGems: false-alarm rates are measured; no malicious samples with code were available.

## Reproduce

    git clone --filter=blob:none --sparse https://github.com/DataDog/malicious-software-packages-dataset dd
    # check out the samples in test/backtest/malicious-cases.json, extract (password "infected") into one dir per case
    NODE_USE_ENV_PROXY=1 node scripts/backtest.mjs --mal cases-with-dirs.json --ben test/benign-backtest.json \
      --cache /tmp/bt-cache --out report.json [--prev]

## Full pipeline with the local model (17 Dec 2026)

Held-out sample: 190 DataDog malware samples (40 per ecosystem/kind, seed 42; none of them in `test/testset-clean.json`,
the set the judge prompt was tuned on) and all 1,084 benign releases. Stage 2 = the monitor's local model (gemma on the
box, `scripts/backtest-box.sh`, results in `eval/backtest-box/`). Static numbers from this branch.

| ecosystem | n | model only (routed and flagged) | + hard facts never silenced | blocked by the model |
|---|---|---|---|---|
| npm (malicious + hijacked) | 80 | 60 % | **84 %** | 50 % |
| PyPI (malicious + hijacked) | 69 | 65 % | **84 %** | 51 % |
| VS Code extensions | 41 | 37 % | **39 %** | 24 % |
| all | 190 | 57 % | **74 %** | 45 % |
| malware published in 2026 | 47 | 36 % | **68 %** | |

Benign (1,084): model only 1 warning (0.1 %); with hard facts never silenced 8 warnings (0.7 %); **0 blocks**.

By kind: brand-new malicious packages are caught by the model (npm 88 %, PyPI 92 % flagged). Hijacked releases of
popular packages are mostly missed by the model (npm 32 %, PyPI 31 %): the payload sits in one big file among normal
code. Their hard facts are there (80 % / 72 %), so `scan.js` now keeps a hard fact as a warning when the model says
benign (`hardFactOverride`). The monitor's ledger gate is unchanged (a warning with a benign verdict never enters it).
VS Code extensions remain the weak spot: most are impersonations with harmless-looking code.

## Round 3: hijacked releases and VS Code (17 Dec 2026)

Misses of the box run (38 of 190) were read one by one. New hard facts:

- `encoded_script`: a long base64 literal that decodes to code ("import ", "#!/", "require(") in a file that runs code (litellm 1.82.7 `proxy_server.py`, utilhttp).
- `crypto_miner`: a process launch next to a Monero wallet or mining pool (ultralytics 8.3.41/42 started XMRig).
- `bun_dropper`: a Python library or an npm install hook that downloads Bun and runs a script with it (lightning 2.6.2/2.6.3, Shai-Hulud 2).
- `startup_payload` (VS Code): small startup code that starts a process and downloads an .exe, contacts a raw IP, writes an autostart entry or runs a .bat/.exe shipped in the extension.
- `install_persistence`: install-time code that writes an autostart entry.
- The model can no longer silence the registry fact "update adds X, created Nh ago" either (all 8 hijacked `@mastra/*` releases added `easy-day-js`, created 19 h earlier and never imported). `backtest.mjs --deps` replays this registry check at each release's own publish time.

| full pipeline (model on routed + hard facts), same 190 held-out cases | before | after |
|---|---|---|
| npm | 83.8 % | **93.8 %** |
| PyPI | 85.5 % | **94.2 %** |
| VS Code | 36.6 % | **41.5 %** |
| all | 74.2 % | **82.6 %** |
| hijacked npm / PyPI | 80.0 % / 72.4 % | **100 % / 93.1 %** |
| malware from 2026 | 70.2 % | **91.5 %** |

The model verdicts are those of the box run; only the static side changed. Because the rules were written from these misses, the other 709 DataDog samples are the check that they generalise (hard-fact rate): hijacked npm 74.5 % -> 90.0 %, VS Code 23.5 % -> 32.1 %, npm/PyPI malicious-intent unchanged. Benign (1,084 releases): hard facts 8 -> 8, no new registry fact, so no new warning.

Still missed: VS Code themes and AI-chat extensions whose sample holds no payload (11 of 21 VS Code misses), npm placeholders with no code.
