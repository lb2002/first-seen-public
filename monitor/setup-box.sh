#!/usr/bin/env bash
# One-time setup of the First Seen live monitor on a Linux machine with a local model server (no root needed).
# Usage (on the box, inside the first-seen folder):  bash monitor/setup-box.sh
set -euo pipefail
cd "$(dirname "$0")/.."
NODE_VER=v24.11.1
NODE_DIR="$HOME/.local/node"
if ! command -v node >/dev/null || [[ "$(node -v)" != v2[2-9]* ]]; then
  echo "== installing Node $NODE_VER to $NODE_DIR"
  mkdir -p "$NODE_DIR"
  curl -fsSL "https://nodejs.org/dist/$NODE_VER/node-$NODE_VER-linux-x64.tar.xz" | tar -xJ -C "$NODE_DIR" --strip-components=1
  export PATH="$NODE_DIR/bin:$PATH"
  grep -q '.local/node/bin' "$HOME/.bashrc" || echo 'export PATH="$HOME/.local/node/bin:$PATH"' >> "$HOME/.bashrc"
fi
echo "== node $(node -v)"
npm install --omit=dev --no-audit --no-fund >/dev/null
echo "== looking for llama-server"
LLAMA_URL="${LLAMA_URL:-}"
if [[ -z "$LLAMA_URL" ]]; then
  for port in 8080 8000 8081 5000 11434; do
    if curl -fsS -m 3 "http://127.0.0.1:$port/v1/models" >/dev/null 2>&1; then LLAMA_URL="http://127.0.0.1:$port"; break; fi
  done
fi
[[ -n "$LLAMA_URL" ]] || { echo "!! no OpenAI-compatible llama-server found; start it with --jinja and set LLAMA_URL"; exit 1; }
echo "== llama-server at $LLAMA_URL, model: $(curl -fsS "$LLAMA_URL/v1/models" | head -c 300)"
echo "== public ledger repo (lb2002/first-seen-ledger)"
KEY="$HOME/.ssh/first_seen_ledger"
[[ -f "$KEY" ]] || ssh-keygen -q -t ed25519 -N "" -f "$KEY" -C first-seen-monitor
LEDGER_DIR="$HOME/first-seen-data/ledger"
export GIT_SSH_COMMAND="ssh -i $KEY -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new"
if [[ ! -d "$LEDGER_DIR/.git" ]]; then
  mkdir -p "$HOME/first-seen-data"
  if git clone -q git@github.com:lb2002/first-seen-ledger.git "$LEDGER_DIR" 2>/dev/null; then echo "   cloned"; else
    echo "!! Could not clone. Add this key as a DEPLOY KEY WITH WRITE ACCESS to github.com/lb2002/first-seen-ledger, then rerun:"; cat "$KEY.pub"; fi
fi
git -C "$LEDGER_DIR" config core.sshCommand "$GIT_SSH_COMMAND" 2>/dev/null || true
git -C "$LEDGER_DIR" config user.name "First Seen monitor" 2>/dev/null || true
git -C "$LEDGER_DIR" config user.email "first-seen@users.noreply.github.com" 2>/dev/null || true
LEDGER_PUSH_DEFAULT=0; [[ -d "$LEDGER_DIR/.git" ]] && LEDGER_PUSH_DEFAULT=1
mkdir -p "$HOME/.config/first-seen" "$HOME/.config/systemd/user"
ENV="$HOME/.config/first-seen/monitor.env"
[[ -f "$ENV" ]] || cat > "$ENV" <<EOV
LLAMA_URL=$LLAMA_URL
DATA_DIR=$HOME/first-seen-data
# After the Forge app is deployed: paste the web trigger URL and the API key from the admin page.
FORGE_INGEST_URL=
FORGE_INGEST_KEY=
LEDGER_PUSH=$LEDGER_PUSH_DEFAULT
# Automatic reports to ossf/malicious-packages (all gates in monitor/autoreport.mjs). Classic GitHub token with public_repo scope,
# the same kind Gatekeeper used. Empty = only drafts in DATA_DIR/reports/pending. AUTOREPORT=dry logs instead of submitting.
GITHUB_REPORT_TOKEN=
AUTOREPORT=live
EOV
cat > "$HOME/.config/systemd/user/first-seen-monitor.service" <<EOU
[Unit]
Description=First Seen live monitor
After=network-online.target

[Service]
WorkingDirectory=$PWD
EnvironmentFile=$ENV
ExecStart=$(command -v node) monitor/monitor.mjs
Restart=always
RestartSec=30

[Install]
WantedBy=default.target
EOU
systemctl --user daemon-reload
systemctl --user enable --now first-seen-monitor.service
loginctl enable-linger "$USER" 2>/dev/null || echo "(optional) ask an admin: sudo loginctl enable-linger $USER  so it runs without a login session"
echo "== running. Logs: journalctl --user -u first-seen-monitor -f"
