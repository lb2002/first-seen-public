#!/usr/bin/env bash
# Syncs the shared engine into bitbucket/ so it can be deployed as its own Forge app.
set -euo pipefail
cd "$(dirname "$0")/.."
rm -rf bitbucket/src bitbucket/static
mkdir -p bitbucket/src/forge
cp -r src/engine bitbucket/src/engine
cp src/forge/{review,runtime,worker,redact}.js bitbucket/src/forge/
cp bitbucket-src/forge/{mergeCheck,jiraLink,settings,bbWorker}.js bitbucket/src/forge/
mkdir -p bitbucket/src/frontend && cp bitbucket-src/frontend/settings.jsx bitbucket/src/frontend/
cp package.json package-lock.json bitbucket/
[[ -e bitbucket/node_modules ]] || ln -s ../node_modules bitbucket/node_modules
echo "bitbucket/ ready: cd bitbucket && forge lint && forge deploy"
