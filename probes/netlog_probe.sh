#!/usr/bin/env bash
# NetLog flags probe for macOS and Linux (phase 1 Task 2).
# Usage:
#   macOS: probes/netlog_probe.sh <App name for open -a, e.g. Claude> <log file>
#   Linux: probes/netlog_probe.sh <app binary path, e.g. /usr/share/cursor/cursor> <log file>
# Prints counts only. The log holds tokens and is deleted at the end.
set -euo pipefail

app=${1:?app name or binary}
log=${2:?log file path}
flags=(--log-net-log="$log" --net-log-capture-mode=Everything)

wait_gone() {
  for _ in $(seq 1 60); do
    pgrep -f "$1" >/dev/null || return 0
    sleep 1
  done
  echo "FAIL: app still running after 60 s; quit it fully and retry" >&2
  exit 1
}

case "$(uname -s)" in
Darwin)
  osascript -e "quit app \"$app\""
  wait_gone "/$app.app/Contents/MacOS/"
  open -n -a "$app" --args "${flags[@]}"
  ;;
Linux)
  pkill -TERM -f "^$app" || true
  wait_gone "^$app"
  nohup "$app" "${flags[@]}" >/dev/null 2>&1 &
  ;;
*)
  echo "unsupported OS; use probes/netlog_probe.ps1 on Windows" >&2
  exit 1
  ;;
esac

sleep 5
echo "check 3, flags on the main process command line (no --type=):"
for pid in $(pgrep -f -- "--log-net-log=$log" || true); do
  args=$(ps -o args= -p "$pid" || true)
  case "$args" in *--type=*) ;; *) echo "  main pid $pid: --log-net-log yes, --net-log-capture-mode=Everything $([[ $args == *--net-log-capture-mode=Everything* ]] && echo yes || echo no)" ;; esac
done

size() { wc -c <"$log" 2>/dev/null || echo 0; }
s1=$(size)
read -r -p "Send one chat message in the app now, then press Enter. "
s2=$(size)
echo "check 1, file grows: $s1 -> $s2 bytes"

read -r -p "Quit the app normally (menu Quit), wait for it to close, then press Enter. "
echo "check 2, body bytes: SOCKET_BYTES_SENT names $(grep -c 'SOCKET_BYTES_SENT' "$log" || true), \"bytes\" params $(grep -o '"bytes":"' "$log" | wc -l)"
ending=$(tr -d '[:space:]' <"$log" | tail -c 2)
echo "check 4, file ends with ]}: $([[ $ending == ']}' ]] && echo yes || echo "no ($ending)")"

rm -f -- "$log"
echo "log deleted"
