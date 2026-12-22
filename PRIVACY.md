# First Seen privacy policy

First Seen is a pair of Atlassian Forge apps: "First Seen" (Jira, Rovo agent, MCP tools) and "First Seen for Bitbucket" (merge check). Both run entirely on Atlassian's Forge platform. The live monitor that feeds the public First Seen network runs separately and only reads public package registries.

**What the apps read.** In Bitbucket: the list of changed files of a pull request and the contents of dependency manifests, MCP configuration files and GitHub Actions workflows in that pull request, plus the pull request title, branch name and link. In Jira: the issue key of the issue a panel is shown on and, when a user asks the Rovo agent to create an issue, the project's issue types. They do not read other source code, Confluence pages or user profiles.

**What they send out.** Package names and versions are looked up on public registries (npm, PyPI, crates.io, RubyGems, Open VSX, Hugging Face) and on api.osv.dev. Excerpts of the *public* package code are sent to Atlassian's Forge LLM service for judgement. The public First Seen network feed is downloaded from raw.githubusercontent.com (this repository); nothing is uploaded to it from your site. When you connect the Bitbucket app to your Jira site, pull request results (repository, pull request link and title, packages and verdicts) are sent from the Bitbucket app to your own Jira site's First Seen app. No customer source code, secrets or personal data are sent to any of these services. MCP configuration values that look like secrets are never forwarded.

**What they store.** In Forge storage of your own site or workspace: cached scan results per package version, findings (package, version, decision, time, pull request link and title), the link between Jira issue keys and pull request results, and admin settings. Nothing is stored outside Atlassian's Forge storage.

**Retention.** Data is deleted when an app is uninstalled. Admins can clear the allow list and settings at any time.

**Contact.** Open an issue in https://github.com/lb2002/first-seen-ledger/issues.
