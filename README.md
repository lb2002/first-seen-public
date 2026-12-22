# First Seen

**First Seen keeps malicious packages out of your codebase, even on day zero, before any advisory exists. It reads the code of every new dependency in your pull request and blocks the merge if it is malware, with the exact lines as proof.**

Your team adds new dependencies every day, and now your AI coding agents do too, all day long. When one of them is brand-new malware, every advisory-based check still says "no known issues". First Seen closes that gap where you already work: a native Bitbucket merge check, the Jira issue, Rovo, and an MCP server your coding agents ask before they install anything. It covers npm, PyPI, crates.io, RubyGems, Open VSX, Hugging Face models, MCP server configs and GitHub Actions. And don't trust our detection times, check them: two independent timestamp authorities sign every new flag before the package is even named.

> **22 Dec 2026, 09:20 UTC, live feed:** 606,616 releases checked · 133 flags confirmed by a public advisory or takedown · where OSV gives an exact time, a median **1.2 h before the advisory became public** · since the current publication rule went live (18 Dec 13:44 UTC) **101 of 102** decided flags confirmed, 1 withdrawn, 19 still open · first live npm leads: three backdoored WhatsApp libraries flagged **6 to 9.7 h before their advisories** · every proof re-checkable in your browser. (The demo video was recorded with the 20 Dec numbers; live numbers are always in [feed.json](https://github.com/lb2002/first-seen-ledger/blob/main/feed.json) `stats`.)

Why this matters: advisory-based scanners only tell you about *known* bad versions. Malicious packages are different: they are published, installed and steal secrets within minutes of upload, while no advisory exists yet. In First Seen's live data the public advisory follows hours later; some packages never get an advisory at all: since May 2025, npm's `f0-errors` 3.1.0 has sent the installing machine's hostname, username, home directory and DNS servers to a hardcoded ngrok address (it looks like a dependency-confusion probe), with no OSV entry. First Seen reads the actual code of every new dependency, lets Claude judge it with line-level evidence that code verifies, and blocks the merge if it is malware.

## At a glance

- **It works live** (detail as of 19 Dec 12:45 UTC; the headline above is newer). Since 16 Dec the First Seen monitor has read 227,796 new releases on six registries. 85 of its flags were later confirmed by a public advisory (OSV, RustSec) or a Hugging Face takedown; the 76 with an exact OSV time were flagged a median **1.4 h before the advisory became public** (max 2.5 h), and a median 31 s after upload. 12 of those 76 First Seen had also reported to OpenSSF itself (at least the first, pyhrev99, reached OSV through an independent source, kam193); without those 12 the median is about the same, 1.45 h. Measured against OSV's backdated "published" time (roughly OpenSSF's own automated analysis) the median head start is 1.0 h. Under the current publication rule (since 18 Dec 13:44 UTC) 54 of 54 decided flags were confirmed and none withdrawn (9 still open). Live numbers in [feed.json](https://github.com/lb2002/first-seen-ledger/blob/main/feed.json) `stats`.
- **It blocks where teams merge.** A native Bitbucket merge check (no Pipelines) fails the pull request and cites the malicious code lines. Jira shows the result on the issue, and Rovo and coding agents (MCP) ask First Seen before they install anything.
- **You don't have to trust our clock.** Every flag since 17 Dec 17:00 UTC is signed by DigiCert and Sectigo (RFC 3161) within minutes (median about 2.5 min, 19 Dec) and later anchored in Bitcoin, before the package is named (older finds: Bitcoin only, or monitor clock; the finds page says which). See the [finds page](https://lb2002.github.io/first-seen-ledger/), or [re-check every proof in your browser](https://lb2002.github.io/first-seen-ledger/verify.html?run) (about 1–2 minutes for all proofs).
- **We can't cherry-pick our hits.** A timestamp proves *when*, so a skeptic asks: did you commit to many guesses and reveal only the winners? No. Every flag is published as a salted, timestamped commitment batch the moment it is stamped, *before* anyone knows whether it will be confirmed, and the feed counts every outcome: confirmed, still open, and the 204 flags we later withdrew as false positives (most of them from before the publication rule). Releases we flag but hold back get sealed records that are timestamped the same way (1,594 open on 19 Dec), so even a held-back release shows when it was first recorded. Our precision is as checkable as our lead time.
- **Try it now:** `npx first-seen npm:f0-errors@3.1.0` (an install-time data-exfiltration probe with no advisory: **Block** with the cited lines), or install the two apps ([judge steps](#install-and-try-it-judges), about 10 minutes).

## Try it in 30 seconds

```bash
npx first-seen npm:f0-errors@3.1.0              # sends host data to an ngrok address on install, no advisory: BLOCK with the cited lines
npx first-seen package-lock.json                # every dependency, only findings are listed
npx first-seen --sarif package-lock.json        # checks the lockfile and writes first-seen.sarif for GitHub code scanning / other SARIF dashboards
npx first-seen npm install left-pad             # in a project folder: checks the package and its new dependencies, then installs
```

No account and no setup. For teams: the Jira and Bitbucket apps below.

## Live coverage, per registry (honest)

Malware that OSV listed after the ledger gate (16 Dec 17:30 UTC), compared with what First Seen flagged and later saw confirmed, checked 19 Dec against the OSV export. PyPI and crates.io delete malware together with its upload time, so those rows count packages by OSV publish time (their advisories usually follow upload within hours). npm keeps upload times, so the npm row counts only releases uploaded after the gate: OSV listed 41 more npm packages in this period that were uploaded before the monitor started, some weeks earlier.

| Registry | OSV malware packages | Flagged by First Seen, then confirmed | Status |
|---|---|---|---|
| PyPI | 60 | 48 (80%) | **proven live**: several campaigns, including pyhrev, the wallet stealers and the rdx Telegram backdoor |
| crates.io | 5 | 5 | **proven live** (one campaign, numkeys) |
| npm | 12 packages (17 releases) uploaded after the gate | 1 (udclient 7.0.5, flagged 24 min after OSV published it) | **our weak spot.** Most misses fall on 16/17 Dec, before fixes for registry CDN lag, lost queues on restart and placeholder (`0.0.0-stage`) packages; two releases were judged benign (create-shopnex-app, and a Baileys fork before Claude became the judge for WhatsApp auto-follow on 19 Dec). Two later Baileys releases were flagged on 19 Dec when re-checked, before OSV listed those versions (not on first sight, so no lead is claimed). **First proven live npm leads (19/20 Dec):** three backdoored Baileys forks, flagged on first sight and timestamped, 6.1 to 9.7 h before their advisories became public (MAL-2026-22112..22114, see below). |
| RubyGems | 2 by publish time (at least one uploaded before the gate) | 0 | supported, not proven live |
| Open VSX, Hugging Face | no OSV feed | Hugging Face: 4 repos of one uploader, confirmed by Hub takedown | supported, not proven live |

### A real case: `py-eth-wallet` 1.0.0, 18 Dec

| Time (UTC) | What happened |
|---|---|
| 13:44:50 | Uploaded to PyPI (part of a 14-package wallet-stealer campaign that sent keys to `b1twallet.org`) |
| 13:45:20 | **First Seen flags it, 30 s after upload.** Within minutes the public First Seen feed lists it as a provisional block, which the merge check, `npx first-seen`, Rovo and MCP apply |
| 13:48 | Flag signed by DigiCert and Sectigo (RFC 3161): proof of the time, before the package was named anywhere |
| 15:37:12 | OSV advisory MAL-2026-22048 becomes public. Only now can advisory-based scanners (Dependabot, pip-audit, OSV-Scanner) match it |

For **1 h 52 min** a team without First Seen could merge and install it with no warning; a team with First Seen got a failed check. Every confirmed find has the same before/after on the [finds page](https://lb2002.github.io/first-seen-ledger/).

### npm too: three WhatsApp-library backdoors, 19/20 Dec

Forks of the popular WhatsApp library Baileys that hide a backdoor. All three were flagged by the live monitor on first sight and signed by DigiCert and Sectigo before the package was named; OSV listed them as MAL-2026-22112, -22113 and -22114 (credited to Amazon Inspector) on 20 Dec.

| Package | Uploaded (UTC) | Flagged | Advisory public (UTC) | Head start |
|---|---|---|---|---|
| `@mellychan/baileys` 8.0.0 | 19 Dec 17:20:08 | 10 min after upload | 20 Dec 03:14 | **9 h 44 min** |
| `@zervonexx/baileys` 6.0.2 | 19 Dec 20:52:06 | 24 s after upload | 20 Dec 03:14 | **6 h 22 min** |
| `@randev350/baileys` 1.0.0 | 19 Dec 21:05:43 | 2.7 min after upload | 20 Dec 03:14 | **6 h 6 min** |

From the live [feed.json](https://github.com/lb2002/first-seen-ledger/blob/main/feed.json) (`revealed`, `lead_hours_public`), checked 20 Dec 05:00 UTC.

### What blocks on which plan

| You have | What First Seen does |
|---|---|
| Any Bitbucket plan, or none | `npx -y first-seen@latest package-lock.json` as a CI step exits 2 on malware and **fails the build** ([CI](#run-it-on-your-own-machine-no-atlassian-site)) |
| Bitbucket Free / Standard + the app | The merge check fails on the pull request and comments with the cited lines; the Merge button stays usable |
| Bitbucket Premium (the free trial is enough) + the app | The required merge check **locks the Merge button** |
| Jira / Rovo / coding agents | Result on the issue; Rovo and MCP agents ask before they install |

## Measured (16–18 Dec 2026)

| | Result | Reproduce |
|---|---|---|
| Real malware, OSV-confirmed versions (local model, prompt fs-v2) | 38/43 flagged, 33 blocked | `TESTSET=test/testset-clean.json PROMPT=fs-v2 node scripts/eval-llm.mjs local 60` |
| Benign packages (popular + brand-new) | 0/60 false alarms | same run |
| Live false positives from 16 Dec (regression set) | 0/31 reach the ledger | `node scripts/eval-tiers.mjs` |
| **Held-out**, full pipeline with local model: 190 historical malware releases the prompt never saw / 1,084 benign | npm 84%, PyPI 84%, VS Code 39% (74% overall) flagged; 0 benign blocked, 8 warned (0.7%) | `bash scripts/backtest-box.sh` (PR #3), [docs/BACKTEST.md](docs/BACKTEST.md) |
| Static stages, 899 historical malware samples / 1,084 benign releases | 72% of malware routed to the judge, 0.6% benign hard facts | `node scripts/backtest.mjs`, [docs/BACKTEST.md](docs/BACKTEST.md) |
| Hugging Face pickle scanner | 4/4 readable malicious models, 0/60 top PyTorch models | `node scripts/eval-hf.mjs` |
| Live ledger, 16–19 Dec (all rules so far; 19 Dec 12:45 UTC) | 85 flags confirmed by OSV, RustSec or a Hugging Face takedown; 204 withdrawn as false positives, most from before the ledger gate. Median 1.4 h before the advisory became public in OSV (1.0 h vs OSV's backdated "published", roughly OpenSSF's automated analysis) | [feed.json](https://github.com/lb2002/first-seen-ledger/blob/main/feed.json) `stats` |
| Current publication rule (fact + judge + no Claude veto, [docs/DECISIONS.md](docs/DECISIONS.md)) replayed on the 239 live flags frozen on 18 Dec (the replay set) | 19/19 confirmed finds still published, 0/204 withdrawn false positives published. The rule was built from these cases, so this is a regression test, not a held-out number; live precision under the rule is in feed `stats.sinceDecisionRule` | `npm test` (test/unit/live-replay.test.mjs), `node scripts/replay-live.mjs` |
| Second live campaign (18 Dec): crypto-wallet stealers on PyPI, 14 packages / 28 releases, **all 28 confirmed by OSV** (MAL-2026-22037..22052, credited to Amazon Inspector and kam193) | First wave (`bip39-utils`, `eth-account-utils`, `eth-keychain-utils`, `defi-signer-utils`): flagged 9 min after upload, DigiCert + Sectigo 13:30:43 UTC, about 15 min before OSV published them and about 40 min before the advisories became public (14:11 UTC). Second wave (`py-eth-keystore`, `py-eth-wallet`, `py-solana-wallet`, `tron-wallet-utils`, `walletconnect-utils`, `web3-wallet-utils`): flagged 27–108 s after upload, DigiCert + Sectigo 13:48/13:52 UTC, about 1 h 20 min before OSV published them (15:07–15:13 UTC) and about 1 h 45 min before the advisories became public (15:37 UTC). | [finds page](https://lb2002.github.io/first-seen-ledger/), `node verify.mjs py-eth-wallet` |
| Live monitor | first live find `pypi:pyhrev99@0.0.1` blocked within a minute of upload; later releases of the same campaign were flagged and timestamped (RFC 3161) minutes ahead of OpenSSF's own automated analysis, the earliest time OSV now lists for them | [first-seen-ledger](https://github.com/lb2002/first-seen-ledger) |

The prompt was tuned on the 43-version set, so treat 38/43 as a development-set number; the held-out, backtest and live numbers are not tuned on. Without the hard-fact rule (a strong code rule in install-time code overrides a model "benign" to warn) the model alone flags 57% of the held-out sample.

## How it compares

Checked against each tool's own documentation on 19 Dec 2026. Others detect early too. What nobody else in this table does: block natively at the Bitbucket merge check, and have every detection time signed by two independent timestamp authorities, so you can check it instead of trusting it.

In one line each (of the tools below, checked 19 Dec 2026):

- **Proof, not a blog post.** Vendors publish "detected within N minutes" claims you have to trust; First Seen publishes timestamps from DigiCert and Sectigo, plus every withdrawn flag.
- **At the merge button, without CI.** Socket on Bitbucket is a Pipelines step; Snyk's native Bitbucket app checks vulnerabilities and licenses. First Seen is a native merge check that reads package code, MCP configs and GitHub Actions in the same check.
- **The model can't make up evidence.** Every line Claude cites is checked by code against the real archive before anything is blocked.
- **Built for the agent era.** Rules for packages that turn your coding agent into the attacker (`--dangerously-skip-permissions` plus a wipe or secret-hunting prompt, install-time writes to `.claude/settings.json` or `.cursorrules`, GGUF chat templates that tell an agent to run a download).

| | Reads package code for malware with no advisory yet | Blocks in Bitbucket without Pipelines | Detection time publicly verifiable |
|---|---|---|---|
| `npm audit` | No: sends package names and versions to the registry and reports its advisories ([docs](https://docs.npmjs.com/cli/v11/commands/npm-audit/)) | No (CLI) | n/a |
| OSV-Scanner | No: checks lockfiles against OSV.dev, which includes `MAL-` malware entries once they are published ([repo](https://github.com/google/osv-scanner)) | No (CLI / CI step) | n/a |
| OpenSSF package-analysis | Yes: runs new uploads in a sandbox; results feed OSV ([announcement](https://security.googleblog.com/2022/04/the-package-analysis-project-scalable.html)) | No: it blocks nothing itself | Through OSV's timestamps |
| Socket | Yes: static analysis plus an AI review, minutes after publish ([glossary](https://socket.dev/glossary/malware-detection)) | No: runs as a Bitbucket **Pipelines** step with an API key ([docs](https://docs.socket.dev/docs/socket-in-your-bitbucket-pipeline)) | Vendor-reported |
| Snyk (Bitbucket Cloud app) | The app detects vulnerabilities in open-source components; its docs do not mention malicious packages ([docs](https://docs.snyk.io/developer-tools/scm-integrations/organization-level-integrations/bitbucket-cloud-app)) | Yes (native app) | n/a |
| **First Seen** | Yes: static rules, then Claude; cited lines are checked by code against the real archive | Yes: native Forge merge check, also covers MCP configs and GitHub Actions | Yes: every flag is a salted commitment signed by DigiCert and Sectigo (RFC 3161) and anchored in Bitcoin before the package is named. Commitment batches are public as soon as they are stamped, whether the flag is later confirmed or withdrawn (the feed counts 204 withdrawn), so a hit cannot be picked out after the fact |

## What it does

| Where | What happens |
|---|---|
| **Bitbucket merge check** | Every pull request that changes `package.json`, `package-lock.json`, `requirements.txt`, `pyproject.toml`, `Cargo.toml`/`Cargo.lock`, `Gemfile`/`Gemfile.lock`, `.vscode/extensions.json`, an MCP config (`.mcp.json`, `claude_desktop_config.json`) or a GitHub Actions workflow is checked. Malware fails the check and gets a PR comment with the cited code lines and what to do next (remove it, or allow a false positive in one click). |
| **Jira issue panel** | Shows the result of every Bitbucket PR whose branch or title contains the issue key, plus a "check a package before you add it" box with a **blind check** that ignores advisories (what First Seen would have said on day one). |
| **Rovo agent** | "Is `left-pad@1.3.0` safe?", "Check this MCP config", "What did First Seen block this week?", "Create a security issue for it". |
| **Rovo MCP server** | Coding agents (Rovo Dev, Claude Code, Cursor…) call `check-package`, `check-mcp-config`, `check-workflow` or `check-dependencies` *before* they install anything. An open [skill.md](skills/first-seen/SKILL.md) tells any agent when and how. |
| **Admin page** | Tabs: Overview (setup checklist that ticks itself, "See a real block"), Findings, Settings (block or warn mode, saved on click; Bitbucket connection code; ticket project; allow list), Live network, Help. Findings with **head start before the public advisory** and a one-click **Allow this version** for false positives (one version only, so a later hijacked release is still checked), live network stats. Allowed versions pass on the very next merge attempt. |
| **Live monitor + timestamp ledger** | Follows new releases on npm, PyPI, crates.io, RubyGems, Open VSX and Hugging Face; each strong detection is committed as a salted hash, timestamped at once by two RFC 3161 authorities (DigiCert, Sectigo) and later anchored in Bitcoin (OpenTimestamps), shared with every installation as a hash (this keeps the list from reading as public accusations; anyone who already knows a name can still match it), and named once an advisory confirms it. |

## Install and try it (judges)

About 10 minutes with a Jira site and a Bitbucket team workspace you already have (20–30 minutes if you first create a free Jira site, a project and a workspace). Two Forge apps, because Forge does not allow Bitbucket and Jira scopes in one app. No Atlassian site at hand? `npx first-seen npm:f0-errors@3.1.0` shows the same engine in 30 seconds.

| # | Do | You should see |
|---|---|---|
| 1 | **[Install First Seen for Jira](https://developer.atlassian.com/console/install/40876ed7-60aa-4523-b5e8-397bf15fd809?signature=AYABeFd4uvzpOtXTve5fFoKjddkAAAADAAdhd3Mta21zAEthcm46YXdzOmttczp1cy13ZXN0LTI6NzA5NTg3ODM1MjQzOmtleS83MDVlZDY3MC1mNTdjLTQxYjUtOWY5Yi1lM2YyZGNjMTQ2ZTcAuAECAQB4CxqLTo9l4lqXuFjNim1xJM%2Bp%2F3TVP9xHS2BrU5DRRucBlTijy%2F3EwsWVvsLwzrNB%2FgAAAH4wfAYJKoZIhvcNAQcGoG8wbQIBADBoBgkqhkiG9w0BBwEwHgYJYIZIAWUDBAEuMBEEDLNYRnQAbD%2B%2Fx%2B2dMgIBEIA7rjzYxLRwcmCJE6eFL3qOlHuNSqeLeC9viHhV8SBnfeZzc3c7yAdY4Lcce6N5VIQaVOAZtYNTdVojkDcAB2F3cy1rbXMAS2Fybjphd3M6a21zOmV1LXdlc3QtMTo3MDk1ODc4MzUyNDM6a2V5LzQ2MzBjZTZiLTAwYzMtNGRlMi04NzdiLTYyN2UyMDYwZTVjYwC4AQICAHi9bVMAkme4qVQX1fQHo6ePw3H40A7cGfz7yrmSfBWMXgH4hIOGsKIeHTp72TmTiJhzAAAAfjB8BgkqhkiG9w0BBwagbzBtAgEAMGgGCSqGSIb3DQEHATAeBglghkgBZQMEAS4wEQQMseqT96KXPI7vAPq7AgEQgDt2pVJFTtwbwW%2FnyRLnlKnWERaTiYJLhDvYoqDEn16Y6AGQwiEzRJbIKUngTuCIDlgr8vljDljGm3ao%2BQAHYXdzLWttcwBLYXJuOmF3czprbXM6dXMtZWFzdC0xOjcwOTU4NzgzNTI0MzprZXkvNmMxMjBiYTAtNGNkNS00OTg1LWI4MmUtNDBhMDQ5NTJjYzU3ALgBAgIAeDYASx0XCjkny4iLV6vz%2BKtEGSGT6kdt0QRpkn6D%2FlVEAc8G0CFmN%2FFvsXvdJeLigZkAAAB%2BMHwGCSqGSIb3DQEHBqBvMG0CAQAwaAYJKoZIhvcNAQcBMB4GCWCGSAFlAwQBLjARBAztFolamSoQEu3gWb4CARCAO3X3JSMnaMNMmfCsLy%2F4T0xlhsAYkkUa1KixJvKHXfontJsEWZSBJWMF26m0Q%2BZl9VqXpv2KXat4BOE6AgAAAAAMAAAQAAAAAAAAAAAAAAAAADwYonh5EUG6WZ3WUAvoKo3%2F%2F%2F%2F%2FAAAAAQAAAAAAAAAAAAAAAQAAADJbEp6jWjgmp4GyxIgrASo1XRuEzSrGdW4ZJj1wOi1ChKnMR0w7I3lFiovO1sSEoxkVhZ%2BR4qul4%2FCTlS%2B1mDk2XRA%3D&product=jira)**, pick your site (it needs at least one Jira project). The consent page lists about 13 outside domains (npm, PyPI, crates.io, RubyGems, Open VSX, Hugging Face, OSV, GitHub raw files): First Seen downloads public package files from them and sends only package names and versions, never your code or issue data. | "First Seen" under Settings (gear) → Apps. |
| 2 | Open **Settings → Apps → First Seen**. On the **Overview** tab press **Run it** under *See a real block*. | The setup checklist, then **Block** for `npm:f0-errors@3.1.0` with 3 cited code lines (install hook, host data collected, POST to an ngrok tunnel) and the next step. |
| 3 | Open any issue, in the **First Seen** panel press **Try a real malicious package** (or type `left-pad@1.3.0`). | The same block with cited lines; `left-pad` shows **Pass**. Tick *Blind check* to ignore advisories. |
| 4 | **[Install First Seen for Bitbucket](https://developer.atlassian.com/console/install/7ea712b8-3475-4b74-9913-e279b1eb5fa7?signature=AYABeHBif0DCp1fza4fkQRXEKsQAAAADAAdhd3Mta21zAEthcm46YXdzOmttczp1cy13ZXN0LTI6NzA5NTg3ODM1MjQzOmtleS83MDVlZDY3MC1mNTdjLTQxYjUtOWY5Yi1lM2YyZGNjMTQ2ZTcAuAECAQB4CxqLTo9l4lqXuFjNim1xJM%2Bp%2F3TVP9xHS2BrU5DRRucBhg4moM5vmYEz6Z%2F4Qo%2FJZAAAAH4wfAYJKoZIhvcNAQcGoG8wbQIBADBoBgkqhkiG9w0BBwEwHgYJYIZIAWUDBAEuMBEEDI%2Bmd8X1LDNIhVmZvgIBEIA7bwqkB%2BHb7QeyXPP0GSi%2F2aAi54mTRNbniLN0VqKmdR7fNhWVj6qLE9dTBvOPsl4VXv3dZ7mutECCj6QAB2F3cy1rbXMAS2Fybjphd3M6a21zOmV1LXdlc3QtMTo3MDk1ODc4MzUyNDM6a2V5LzQ2MzBjZTZiLTAwYzMtNGRlMi04NzdiLTYyN2UyMDYwZTVjYwC4AQICAHi9bVMAkme4qVQX1fQHo6ePw3H40A7cGfz7yrmSfBWMXgFVjA%2F1MoMXYB9sTiCq7LknAAAAfjB8BgkqhkiG9w0BBwagbzBtAgEAMGgGCSqGSIb3DQEHATAeBglghkgBZQMEAS4wEQQMKnx%2BQ%2B3CfOt3ekXqAgEQgDtx52OsN66C6lnAzOzLi%2BKQJVfqCoYO%2FTvLXOn9TuYv4wcpppofYrs6LrifIA5hVJHVUKi9fnQev0UCjgAHYXdzLWttcwBLYXJuOmF3czprbXM6dXMtZWFzdC0xOjcwOTU4NzgzNTI0MzprZXkvNmMxMjBiYTAtNGNkNS00OTg1LWI4MmUtNDBhMDQ5NTJjYzU3ALgBAgIAeDYASx0XCjkny4iLV6vz%2BKtEGSGT6kdt0QRpkn6D%2FlVEAdQBccczRCPHZFrW%2Bii5JvMAAAB%2BMHwGCSqGSIb3DQEHBqBvMG0CAQAwaAYJKoZIhvcNAQcBMB4GCWCGSAFlAwQBLjARBAwrdYP7%2BjC4lL3YfUQCARCAO%2F1Cu4N2Cwf1Dq4FkjuE%2FH48LqlQ5KjskynjLlHpYnHLM3aWbeT4mh%2FDvWegbjftfHpS0UT3dlbaDg9pAgAAAAAMAAAQAAAAAAAAAAAAAAAAAHzBftrdCoqRj5phcvaIvvD%2F%2F%2F%2F%2FAAAAAQAAAAAAAAAAAAAAAQAAADI7mE8HDvAlzoZfgyRs98AinW4EYn3aMBKgjCzjw1ZWHh72t3vJeqZLVt%2BNAxFZr30tb5pJxDrv%2FncWHMr73W5C05M%3D&product=bitbucket)** in a **team** workspace (Forge apps do not run in personal workspaces). Then turn the check on per repository: **Repository settings → Workflow → Custom merge checks**, next to *First Seen for Bitbucket* **Add check → First Seen dependency check**, Branch **All branches** (works on free Bitbucket; on Premium you can add it once for every repository under **Workspace settings → Custom merge checks**, which is greyed out on free). For the sample repository in step 6, do this in your fork. Pipelines can stay off. | **Workspace settings → First Seen** shows the three setup steps and its own **See a real block**. |
| 5 | Optional, to lock the Merge button (Premium; the free trial is enough): tick **Required** on the check, and add **Workflow → Branch restrictions** for `main` → *Merge settings* → **Prevent a merge with unresolved merge checks**. Both together lock it. | Nothing yet; step 6 shows it. |
| 6 | **Fork [first-seen/try-first-seen](https://bitbucket.org/first-seen/try-first-seen)** into your workspace (⋯ → Fork this repository) and open a pull request from its branch `try-first-seen` into `main`. That branch adds `"f0-errors": "3.1.0"` to `package.json`; nothing in the repository installs it. Or add that line in your own repository (commands below). Any branch name works; one with an issue key of your Jira site, like `SEC-1-try-first-seen`, also links the result to that issue once connected (below). | The check **fails** with "First Seen: Block f0-errors@3.1.0 …" and a PR comment "⛔ First Seen: Block" with the cited lines and a *Next step*. With step 5 the merge dialog says "Merge not possible" and the button is grey (tested on first-seen-demo PR #2); without it the check shows as failed. **On free Bitbucket the pull request may still say "ready to merge"**: the failed First Seen check and its comment are the result; only Premium can make the check required. The Bitbucket settings page now says **Merge check is running**. |

```bash
git clone https://github.com/lb2002/first-seen-public && cd first-seen-public/demo/repo
git init -b main && git add . && git commit -m "Demo app"
git remote add origin https://bitbucket.org/<workspace>/<repository>.git && git push -u origin main
git checkout -b SEC-1-try-first-seen
sed -i 's/"zod": "3.24.1"/"zod": "3.24.1",\n    "f0-errors": "3.1.0"/' package.json   # macOS: edit package.json by hand
git commit -am "Add f0-errors" && git push -u origin SEC-1-try-first-seen
```

Then open the pull request from `SEC-1-try-first-seen` to `main` in Bitbucket. The check runs within about a minute.

Optional: copy the code under **Connect Bitbucket** (Jira admin page, **Settings** tab) into Bitbucket **Workspace settings → First Seen**; PR results then appear on the Jira issue named in the branch, in Findings and in the Rovo agent. Rovo (sites with Rovo chat; free developer sites have none): pick the **First Seen** agent and ask "Is f0-errors 3.1.0 safe?" (without @) or "What did First Seen block this week?".

### Test the MCP tools (bonus track: Atlassian MCP)

Needs a Jira site **with Rovo activated** (Atlassian's MCP server serves Forge `rovo:mcp` tools only there; free developer sites have no Rovo), the Jira app from step 1 and an MCP client with OAuth sign-in. Tested end to end on 22 Dec with Claude Code on our Rovo demo site:

1. **Atlassian Administration → Apps → Sites → your site → Connected apps → First Seen → View app details**, scroll to **Tools** and press **Enable tools** ("Expose tools to MCP-compatible apps", off by default).
2. `claude mcp add --transport http first-seen https://mcp.atlassian.com/forge/40876ed7-60aa-4523-b5e8-397bf15fd809`
3. Start `claude`, run `/mcp` → *first-seen* → **Authenticate**, pick your site in the browser and accept. Claude Code says "Connected to first-seen".
4. Ask: *"Use First Seen check-package for npm f0-errors 3.1.0. Only check it, do not install anything."* About 20 s later: **block**, malicious with 0.97 confidence, with what the code does (preinstall hook, host data collected, POST to an ngrok tunnel) and that OSV has no advisory. *"Now check npm left-pad 1.3.0 the same way"* gives **pass**.

![First Seen through the Atlassian MCP server in Claude Code: f0-errors blocked, left-pad passes](docs/img/mcp-claude-code.png)

[skills/first-seen/SKILL.md](skills/first-seen/SKILL.md) tells a coding agent when to call which tool. Without a Rovo site, `npx first-seen` runs the same engine locally.

Results, false positives, outages and limits explained: [docs/HELP.md](docs/HELP.md).

## Run it on your own machine (no Atlassian site)

The same engine runs as a command-line check, for a laptop or any CI (Node 22 or later). `npx first-seen …` needs nothing else; to run from source:

```bash
git clone https://github.com/lb2002/first-seen-public && cd first-seen-public
npm install
node bin/first-seen.mjs npm:left-pad@1.3.0 pypi:requests==2.32.3
node bin/first-seen.mjs package-lock.json requirements.txt
node bin/first-seen.mjs --llama http://127.0.0.1:8080 npm:some-new-package   # adds the AI judge on a local model (llama.cpp, Ollama)
node bin/first-seen.mjs --blind npm:f0-errors@3.1.0                          # ignore OSV, as if the package were brand new
node bin/first-seen.mjs                                                       # in a project folder: checks its lockfile, requirements.txt, Cargo, Gemfile
node bin/first-seen.mjs npm install left-pad                                  # install guard: checks the package AND every new dependency it pulls in (resolved without running scripts), then runs npm
node bin/first-seen.mjs pip install requests                                  # pip (also pnpm, yarn, bun, uv): checks the named packages first; check the lockfile afterwards for their dependencies
node bin/first-seen.mjs --ollama qwen3:8b npm:some-new-package                # AI judge via Ollama on your own machine
```

No setup needed: it runs the static tiers, the public First Seen feed and OSV locally, and when they find a package suspicious it asks the hosted First Seen check for an AI review (Claude, cached per version, daily limits). Only the package name and version are sent; scopes mapped to a private registry in `.npmrc` are never sent, and `--offline` never asks the hosted AI review (registries, OSV and the public feed are still downloaded; they name nothing about you). With `--llama`/`--ollama` the AI judge runs on your own machine instead. It also reads `.mcp.json` (MCP servers) and `.github/workflows/*.yml` (GitHub Actions `uses:`), and `--json` prints machine-readable results. Exit code 0 pass, 1 warn, 2 block, 3 error. A pass can carry notes (for example a new maintainer on a popular package); `--verbose` shows them.

```
$ npx first-seen npm install f0-errors@3.1.0
⛔ BLOCK npm:f0-errors@3.1.0  Install-time preinstall script collects hostname, username, home directory, DNS servers … and POSTs it to a hardcoded ngrok tunnel. (Claude, hosted First Seen check)
      package.json:6  preinstall hook runs node index.js automatically on install
      index.js:8  Collects hostname, home dir, username, DNS servers, cwd and package.json into a tracking payload
      index.js:24  Sends the host data via POST over HTTPS to an external ngrok tunnel host
first-seen: not running `npm install f0-errors@3.1.0` because a package was blocked. Use --force to install anyway.
```

In CI (GitHub Actions, Bitbucket Pipelines, GitLab), one step fails the job on malware and writes a summary on GitHub's run page:

```yaml
- run: npx -y first-seen@latest   # checks the lockfile in the repository; exit 2 on malware
```

## How a package is judged

1. **Metadata triage**: install hooks, new publisher, brand-new package, typosquat of a top-8000 name, placeholder versions.
2. **Static content rules** on the real archive (JavaScript, Python, Ruby, Rust; pickle opcodes for Hugging Face): env/credential harvesting, exfiltration, obfuscation, `.pth` autoloaders, setup.py overrides.
3. **Phantom dependencies**: code that loads a package nobody can read (404 or registry placeholder), and updates that add a brand-new dependency (hijack shape).
4. **Diff to the previous version** for popular packages and hijack signals.
5. **Evidence bundle** (≤ 8 000 chars, numbered excerpts) → **Claude via Forge LLM** (Haiku, escalated to Sonnet) returns a verdict through a tool call, citing excerpt lines.
6. **Code, not a model, validates the citations.** A "malicious" verdict without valid code evidence is downgraded. Package text is treated as untrusted data (nonce-fenced, injection attempts are reported).

## Architecture

```
Bitbucket PR ─► mergeCheck ─► review (manifests, MCP, Actions) ─► engine.scanPackage ─► Forge LLM (Claude)
Jira panel / admin ─► resolvers ─┘   mergeCheck ─► Jira web trigger (link-pr) ─► issue panel, findings                                    │            └► Forge KVS cache + findings
Rovo agent + rovo:mcp ─► actions ─┘                                   └► npm / PyPI / OSV (egress allow-list)
Live monitor (own GPU, local model) ─► ledger (OpenTimestamps) ─► web trigger ingest ─► findings
hourly scheduled trigger ─► OSV confirmation ─► lead time
```

Runs on Atlassian Forge (`nodejs24.x`); all data stays in Forge storage. The engine (`src/engine`) is plain JavaScript shared by the Forge app and the monitor.

## Requirements

- Jira Cloud site with Rovo for the agent and MCP server; the Jira panel and admin page work without Rovo.
- Bitbucket Cloud team workspace (Forge apps don't run in personal workspaces). Turn the check on per repository (**Repository settings → Workflow → Custom merge checks**); on Premium a workspace admin can also add it once under **Workspace settings → Custom merge checks**. On Free and Standard plans the check runs, reports and comments. Only **Premium** can mark it *required* so it blocks the merge.

## Develop

```bash
npm install
npm test                    # end-to-end test of all Forge handlers with local stubs (real registries)
npm run eval:llm -- local   # full pipeline with a local llama-server judge
forge register && forge deploy && forge install
```

Monitor on your own GPU box: `bash monitor/setup-box.sh` (installs Node locally, finds llama-server, runs as a systemd user service).

## License

MIT, see [LICENSE](LICENSE).

## Built for Codegeist 2026

Rebuilt from scratch on Forge during the hackathon. The detection approach builds on the author's earlier npm research prototype (Gatekeeper, Meta Llama hackathon 2026).
