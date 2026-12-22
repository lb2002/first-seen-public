# First Seen help

First Seen reads the code of every new dependency and blocks malware, usually before any public advisory exists. This page explains what you see and what to do. Setup steps are in the [README](../README.md#install-and-try-it-judges).

## What the results mean

| Result | Meaning | What to do |
|---|---|---|
| **Block** | The code does something malicious (steals secrets, runs a downloaded payload, opens a backdoor), or the version is known malware. First Seen quotes the lines. | Remove the package or go back to the last version you used. If it was already installed on a laptop or CI runner, rotate the secrets that machine can reach. |
| **Warn** | Something looks unusual but is not clearly malicious, for example a version the registry does not have, a risky install hook, or a release the First Seen live monitor flagged that no public advisory confirms yet. | Read the cited lines before you merge. A warning never blocks the merge. |
| **Pass** | No malicious behaviour found in the code. | Nothing. |
| **Checking** | The deep check did not fit into the time of the merge check and runs in the background. | Wait a minute, then press Merge again or push. Reload the Jira issue to see the finished result. |
| **Check failed** | First Seen could not check the package, for example because the registry did not answer. The message says why. | Nothing to do: a package that could not be checked does not block, and it is checked again on the next push. Exception: if the merge check cannot finish at all, or a pull request changes more than 1,000 files or 1,000 packages, block mode holds the merge until a retry works (see Limits). |

## A false positive

An admin allows exactly that version:

- With Jira connected: **Settings → Apps → First Seen → Findings → Allow this version**.
- Bitbucket only: **Workspace settings → First Seen → Allow list**, one line such as `npm:name@1.2.3` or `pypi:name==1.2.3`.

Then press Merge again. Only that version is allowed, so a later hijacked release is still checked.

## When something is down

The status line at the top of the admin page (**Settings → Apps → First Seen**) shows what works right now; when something is degraded it turns into a warning box that says what still works.

| Down | What First Seen does |
|---|---|
| A package registry (npm, PyPI, …) | The package shows **Check failed** with the reason. The merge is not blocked. It is checked again on the next push. |
| OSV (public advisory database) | The code is still judged. The result is marked incomplete and checked again after 15 minutes. |
| AI review budget used up | Static rules decide (they catch most install-time malware). A package the rules wanted the AI to look at shows as Warn "Not AI-reviewed yet", never as a silent Pass. It is checked again after 15 minutes, once the budget is back. The public check and blind checks from the Jira panel stop 60 calls early, so that last share of the day is kept for merge checks. |
| Jira connection | Bitbucket keeps checking with its last known mode and allow list. Results reach Jira again once the connection works. |

## Limits

- Up to 1,000 changed packages per pull request. Larger changes get one line that names how many were not checked; in block mode that holds the merge (like a pull request with more than 1,000 files). Split the pull request to check the rest.
- AI review: at most 400 model calls per day for the whole site, and a small hourly budget. Popular, unchanged packages rarely need the model.
- Forge allows about 100 network requests per check. A big lockfile therefore finishes part of the packages in the background (**Checking**).
- A Block locks the Bitbucket merge button only on Premium (the free trial is enough), and only with two settings: the First Seen check set to **Required** (Repository settings > Workflow > Custom merge checks), and a branch restriction on your main branch with *Merge settings* > **Prevent a merge with unresolved merge checks** (Repository settings > Workflow > Branch restrictions). On Free and Standard the check still fails and comments, but anyone can merge.

## Coding agents and Rovo

- Rovo: pick the **First Seen** agent and ask "Is f0-errors 3.1.0 safe?" or "What has First Seen blocked recently?".
- MCP (Rovo MCP server): the tools are `check-package`, `check-dependencies`, `check-mcp-config` and `check-workflow`. Call them before an install, not after.
- Command line, no account: `npx first-seen npm:f0-errors@3.1.0` or `npx first-seen package-lock.json`.

## Privacy

Only package names and versions leave Atlassian: to the public registries, OSV and the public First Seen feed. No source code, issue content or user data. Results, settings and the allow list stay in Forge storage. Details: [PRIVACY.md](https://github.com/lb2002/first-seen-ledger/blob/main/PRIVACY.md).
