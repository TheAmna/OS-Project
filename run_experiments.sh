#!/usr/bin/env bash
# run_experiments.sh - main experiment: 5 sleep methods x durations x repetitions,
# watched by three monitors (other user / same user / root).
#
#   ./run_experiments.sh                 # 30 s and 180 s, 5 repetitions
#   DURATIONS="30" REPS=2 ./run_experiments.sh      # quick test
#
# Output (data/main/): ground_truth.csv, monitor_<observer>.csv(+.overhead),
#                      alerts_<observer>.csv, features_<observer>.csv
# All five methods of one (duration, repetition) run at the same time to save time.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/scripts/common.sh"

DURATIONS="${DURATIONS:-30 180}"
REPS="${REPS:-5}"
BURN_MS="${BURN_MS:-2000}"
OUT="${OUT:-$ROOT/data/main}"
METHODS="nanosleep timerfd futex poll trigger_file"

build_all
prepare_work
if [ -e "$OUT/ground_truth.csv" ]; then
    mv "$OUT" "$OUT.old.$(date +%s)"; echo "[info] moved previous results away"
fi
mkdir -p "$OUT"
GT="$OUT/ground_truth.csv"
echo "$GT_HEADER_LINE" > "$GT"
: > "$OUT/sleepers.log"

start_monitors
trap 'stop_monitors "$OUT"' EXIT

for dur in $DURATIONS; do
  for rep in $(seq 1 "$REPS"); do
    echo "[run] duration=${dur}s repetition=$rep/$REPS"
    trig="$WORK/trigger_${dur}_${rep}"; rm -f "$trig"
    pids=()
    for m in $METHODS; do
        args=(-d "$dur" -r "${m}_${dur}_${rep}" -n "$rep" -g "$GT" -b "$BURN_MS")
        [ "$m" = trigger_file ] && args+=(-t "$trig")
        "$WORK/${m}_sleeper" "${args[@]}" 2>>"$OUT/sleepers.log" &
        pids+=($!)
    done
    ( sleep "$dur"; touch "$trig" ) &           # wakes the trigger-file sleeper
    pids+=($!)
    sleep $(( dur + BURN_MS / 1000 + 4 ))
    kill_leftovers "${pids[@]}"
    rm -f "$trig"
    sleep 3                                     # quiet gap between runs
  done
done

stop_monitors "$OUT"
"$ROOT/scripts/run_detectors.sh" "$OUT"
echo "[done] ground truth rows: $(( $(wc -l < "$GT") - 1 ))  ->  $OUT"
