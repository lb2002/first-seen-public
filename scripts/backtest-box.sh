#!/usr/bin/env bash
# Full-pipeline backtest on the monitor box: static stage + the local model (stage 2) on a stratified malware sample
# and on every benign release the static stage routes to the model. Read-only for the live system; uses the GPU.
#   LLAMA_URL=http://127.0.0.1:8090 PER=40 bash scripts/backtest-box.sh
set -euo pipefail
cd "$(dirname "$0")/.."
WORK=${WORK:-$HOME/first-seen-backtest}; PER=${PER:-40}; LLAMA_URL=${LLAMA_URL:-http://127.0.0.1:8090}
python3 -I scripts/datadog-extract.py test/backtest/malicious-cases.json "$WORK" --per "$PER"
mkdir -p "$WORK/out"
node scripts/backtest.mjs --mal "$WORK/cases.json" --judge "$LLAMA_URL" --prev --workers 4 --out "$WORK/out/mal-judged.json" | tee "$WORK/out/mal-judged.txt"
node scripts/backtest.mjs --ben test/benign-backtest.json --judge "$LLAMA_URL" --prev --workers 4 --cache "$WORK/cache" --out "$WORK/out/ben-judged.json" | tee "$WORK/out/ben-judged.txt"
echo "done: $WORK/out (send mal-judged.json + ben-judged.json back)"
