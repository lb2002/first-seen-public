# How First Seen decides

One mechanism, the same code everywhere: the Forge apps, the CLI, the agent hook, the public check and the live
monitor import the engine (`src/engine`). This page says what each level of decision needs and how a decision is
taken back. The tests in `test/unit/gate.test.mjs` check the rules below as invariants.

## Two questions, kept apart

1. **Should this installation take this release?** Answered for one customer, one release, at the moment of the
   check: pass, warn or block. The customer can allow a version (admin allow list). Nothing is published.
2. **Should every installation be told?** Answered by the live monitor. Only this answer touches other people: the
   public feed, the ledger, a report to OpenSSF. It needs more evidence than question 1.

## Evidence

| Kind | Name | What it is | Source |
|---|---|---|---|
| fact | `theft` | A STRONG static rule from `THEFT_FACTS` in code that runs on install or import (not docs, tests, bundles, or an older release): exfiltration endpoint, credential file read and sent (`secret_send`), DNS beacon, hidden channel, persistence, decoded eval, known attacker infrastructure, sandbox/analysis evasion before a payload (`analysis_evasion`), pickle/marshal/eval of network bytes (`remote_eval`), build dependency fetched from a raw URL (`build_dep_url`). On an established package, only hits in install-time files count. For model repos: the scanner's finding in the file the library loads (`MODEL_FACTS`). | rule engine |
| fact | `freshDep` | The release adds a dependency that someone who doesn't maintain this package created hours ago. | registry history |
| judge | `judge` | The primary model says malicious ≥ 0.6 (not protestware), or suspicious ≥ 0.7 with a harm category. With `LEDGER_PANEL=on` (default off) the same-model panel (skeptic + capabilities lens, investigator on a split) REPLACES this judge: only a panel consensus "malicious" counts, a split or benign panel removes the signal; never a second signal. Hugging Face keeps the primary judge. | local model (monitor), Claude (Forge) |
| judge | `claude` | The second, independent model (Claude via Forge). It confirms or vetoes; it never replaces the fact. | Forge webtrigger `op: scan, forceJudge` |

**Soft facts** never count as a signal in any ecosystem, alone or combined: a dependency nobody can read on the
public registry (private, internal, JSR `@jsr/*` and `@std/*`, another registry, unpublished), obfuscation,
downloading or running other code, install hooks, the package being new. They route a release to the judges and
can make it a warning. They never publish it. This one rule covers each ecosystem's quirks without a per-quirk patch.

## Levels

| Level | Who sees it | Needs |
|---|---|---|
| pass | this installation | nothing found, or the judge says benign and no STRONG rule fired |
| warn | this installation | any soft fact above the routing threshold, a judge saying suspicious, or a STRONG rule the judge disagrees with (a hard fact is never silenced) |
| block | this installation | judge malicious ≥ 0.6, or suspicious ≥ 0.9 with cited theft/probe code; an OSV `MAL-*` or RustSec malware entry; a release npm took down. Vetoes: own-release installers, crates and Hugging Face blocks without a static fact go down to warn |
| provisional network block | every installation | a ledger flag published under the rule below (its `basis` in the feed lists a fact and a judge) |
| public report (OpenSSF) | everyone | ledger flag + new package (< 7 days, ≤ 10 versions, not popular) + local model malicious ≥ 0.85 with evidence + a code fact (collect and send in one install-time file, or a STRONG rule in an install file, or `freshDep`) + Claude agrees + not in OSV yet + daily and open-PR limits + breaker |
| confirmed | everyone | the release is in OSV; the monitor reveals the flag with its timestamps |

### The publication rule (ledger and feed)

A release is published only when **a fact shows the behaviour, a judge calls it malicious, and Claude, when it
answers, does not disagree** (`ledgerWorthy` in `src/engine/verdict/gate.js`). In detail:

- The monitor asks Claude for every release that has a fact and a judge (`needsClaude`). If Claude answers and does
  not itself call it malicious, the flag stays on watch. An error or a spent cap is no answer and does not hold it.
- Two models agreeing without a fact is not enough (cloudex-cli, 17 Dec: Claude agreed with the local model on a
  CLI that runs a documented install script).
- Established packages (popular, > 60 days with ≥ 10 versions, or a bulk-publishing scope) need the theft fact in an
  install-time file.
- Model repos (Hugging Face) are exempt from the veto: Claude rates pickle opcode listings poorly (0.2–0.3 on real
  Hub malware), so the scanner's finding plus the primary judge decide.
- One fact states its intent by itself: `channel_autofollow` (SELF_FACTS: on connect, follow a WhatsApp channel whose id
  the user never passed in). The local model misses it (19 Dec: @jetavie404/why benign 0.9, supunfernando-vip-baileys
  no verdict, both OSV malware), so Claude may be its judge: the monitor asks Claude, and the release is published only
  when Claude answers and agrees. An error or a spent cap holds it; the rule alone never publishes. 0/1,084 benign hits.
- Registry spam needs a judge plus the rule that proves it (`proxy_carrier`, `registry_spam`, `redirect_hijack`, `phish_redirect`).

Each flag stores its `basis` (the evidence names), so anyone can see why it was published.

## Proof against our own mistakes (`test/unit/live-replay.test.mjs`)

Every live flag from 16 Dec until the replay set was frozen on 18 Dec 08:15 UTC (239: 19 confirmed, 204 retracted, 16 unclear) is replayed on every `npm test` with
the facts and verdicts recorded at the time, refreshed by the current engine where the release can still be
downloaded (`scripts/replay-live.mjs --rescan`). Result for this rule: 19/19 confirmed finds kept, 0/204 retracted
false positives published (the last one, a Hugging Face model whose pickle imports `cloudpickle`, was fixed in
PR #161). Before 18 Dec the live rule published all 204. The 16 unclear flags are replayed too but count on neither side.
Flags after the freeze are not in the replay set; their live record under this rule is `stats.sinceDecisionRule` in the
public feed (19 Dec 12:45 UTC: 54 of 54 decided confirmed, none withdrawn).

## Release

- **Retraction**: `monitor.mjs --retract` and the Forge `retract` op remove a flag from the feed. The release goes
  back to each installation's own decision right away.
- **Decay**: a provisional block that nobody confirms (no OSV entry, no public report) within 7 days drops to a
  warning by itself (`PROVISIONAL_DAYS` in `network/feed.js`).
- **Re-check**: the Forge `refresh-findings` op re-scans stored findings and retracts the ones that now pass.
- Flags from before this rule (no `basis`) only warn.

## Invariants (tested)

- I1: no single signal publishes, whatever the package.
- I2: soft facts never count, alone or with one judge (the 17/18 Dec false-positive classes).
- I3: a fact plus a judge publishes (pyhrev: theft + judge; numkeys: dns beacon + judge; fresh dependency + judge); two judges without a fact, or a Claude veto, do not; an error is no veto.
- I4: established packages need an install-time fact.
- I5: Hugging Face, spam, protestware and "suspicious, no category" follow their own rules.
- Every theft fact is a STRONG rule; a public report never rests on an unreadable dependency; every surface uses one wording (`netHeadline`).

## Known limits

- A fact and a judge are always required to publish, so a release whose payload sits in an unreadable dependency (the
  2026 animate/tailwind campaign) is only a warning until a judge sees the payload.
- Releases that a registry removes before the monitor fetches them can't be judged (hop-darwin, 17 Dec).
- The npm feed can skip releases (tailwind-animated-css-plugin 3.2.9 never arrived, 17 Dec).

## Measured (18 Dec, `scripts/backtest.mjs`, 1,084 benign releases, static tiers)

- 4 benign releases carry a theft fact (verfy, hol-guard: `eval_decoded`; ms-python.python, ms-toolsai.jupyter:
  `py_env_dump`). None can be published without a judge; the two VS Code ones are established and need the fact in
  an install file.
- Following a hook's local imports (the create-shopnex-app fix) adds no hard fact and no `secret_send` hit on the
  benign set; it adds 2 static-only warnings (two canary builds of @astryxdesign/cli) and routes nx 24.1.1 to the judge.

## Sealed records (held-back releases)

A release the engine warned or blocked on, but the gate held back, gets a salted commitment in a 15-minute
`commitments/<day>/sealed-<time>.txt` batch, stamped like the flag batches (DigiCert + Sectigo RFC 3161, OpenTimestamps).
Nothing about it is published: no flag, no block, no warning. The monitor asks OSV again 1 h, 6 h, 1 d, 3 d, 7 d, 14 d and
30 d after the record (Hugging Face: Hub takedown). If one confirms it, the salt is revealed in `feed.sealed_revealed`
and `revealed-sealed/<month>.jsonl`. The committed line says `verdict: "watch:<verdict>"`, so the proof itself shows it
was a held-back record. These are reported as "recorded before OSV", never as flags or blocks, and are not counted in
`stats.confirmed` or the lead medians. `SEALED_WATCH=off` disables it.

`stats.sinceDecisionRule` counts flags raised since `DECISION_SINCE` (the deploy of this rule): ledger precision going forward.
