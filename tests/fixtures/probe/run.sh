#!/usr/bin/env bash
# Build the probe cache: full Chrome (chrome-headless-shell has no disk cache) loads the probe page
# with a fresh profile, then quits cleanly so the Simple index is written.
# Usage: run.sh <profile dir>. Prints the cache folder for UMBERWATCH_PROBE_CACHE.
set -euo pipefail
profile="${1:?profile dir}"
here="$(cd "$(dirname "$0")" && pwd)"
chrome="$(command -v google-chrome || command -v google-chrome-stable || command -v chromium)"
python3 "$here/server.py" 8765 &
server=$!
trap 'kill "$server"' EXIT
sleep 1
# --no-sandbox: Chrome's sandbox needs user namespaces, which CI containers lack; the page is local.
"$chrome" --headless --no-sandbox --no-first-run --user-data-dir="$profile" \
  --disable-features=DiskCacheBackendExperiment \
  --virtual-time-budget=10000 --dump-dom http://127.0.0.1:8765/ > /dev/null
echo "$profile/Default/Cache/Cache_Data"
