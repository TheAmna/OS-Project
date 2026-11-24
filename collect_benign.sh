#!/usr/bin/env bash
# collect_benign.sh - benign baseline for the false-positive measurement.
# Runs ONLY normal programs (cron-like jobs, polling loops) next to the normal
# idle processes of the machine, watched by the three monitors.
#
#   ./collect_benign.sh            # one hour (3600 s)
#   ./collect_benign.sh 300        # 5 minutes (quick test)
#
# Output (data/benign/): monitor_<observer>.csv, alerts_<observer>.csv, baseline_processes.txt
# Run it on EACH machine/Codespace you use; change OUT=data/benign_<name> to keep them apart.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/scripts/common.sh"

SECS="${1:-3600}"
OUT="${OUT:-$ROOT/data/benign}"

build_all
prepare_work
mkdir -p "$OUT"
ps -eo pid,ppid,user,stat,etime,comm,args > "$OUT/baseline_processes.txt"   # idle processes at the start

start_monitors
trap 'stop_monitors "$OUT"' EXIT

pids=()
for p in 10 45 120; do "$BIN/benign_cron_like" -p "$p" -w "$SECS" -b 200 & pids+=($!); done
for i in 250 1000 5000; do "$BIN/benign_polling_loop" -i "$i" -w "$SECS" & pids+=($!); done
echo "[run] collecting $SECS s of benign data ..."
sleep "$SECS"
kill_leftovers "${pids[@]}"

ps -eo pid,ppid,user,stat,etime,comm,args >> "$OUT/baseline_processes.txt"
stop_monitors "$OUT"
"$ROOT/scripts/run_detectors.sh" "$OUT"
echo "[done] benign data in $OUT"
