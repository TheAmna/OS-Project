#!/usr/bin/env bash
# evasion/run_evasion.sh - adaptive-attacker experiments.
# Runs the three evasive sleepers (chunked sleeps, decoy I/O, mimicry) plus a
# plain nanosleep baseline, each from two places:
#   place=tmp   binary lives in /tmp            (suspicious origin)
#   place=home  binary lives in ~/.cache/...    (clean origin)
# All variants of one repetition run at the same time.
#
#   evasion/run_evasion.sh                      # 30 s, 3 repetitions
#   DURATION=15 REPS=1 evasion/run_evasion.sh   # quick test
#
# Output: data/evasion/ (same file layout as data/main/)
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/../scripts/common.sh"

DURATION="${DURATION:-30}"
REPS="${REPS:-3}"
BURN_MS="${BURN_MS:-1000}"
OUT="${OUT:-$ROOT/data/evasion}"

# program | arguments | tag
VARIANTS=(
  "nanosleep_sleeper||baseline"
  "chunked_sleep|-c 50 -k 300|chunk50ms"
  "chunked_sleep|-c 200 -k 300|chunk200ms"
  "chunked_sleep|-c 1000 -k 300|chunk1000ms"
  "decoy_io|-i 1000 -s 4096|decoy4k"
  "mimic_daemon|-i 1000|mimic1s"
)
PLACES="tmp home"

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

for rep in $(seq 1 "$REPS"); do
  echo "[run] evasion repetition $rep/$REPS"
  pids=()
  for v in "${VARIANTS[@]}"; do
    IFS='|' read -r prog args tag <<< "$v"
    for place in $PLACES; do
      dir="$WORK"; [ "$place" = home ] && dir="$HOME/.cache/sleepmon"
      # shellcheck disable=SC2086
      "$dir/$prog" -d "$DURATION" -r "${prog}_${tag}_${place}_${rep}" -n "$rep" \
          -g "$GT" -b "$BURN_MS" -P "place=$place;tag=$tag" $args 2>>"$OUT/sleepers.log" &
      pids+=($!)
    done
  done
  sleep $(( DURATION + BURN_MS / 1000 + 4 ))
  kill_leftovers "${pids[@]}"
  sleep 3
done

stop_monitors "$OUT"
"$ROOT/scripts/run_detectors.sh" "$OUT"
echo "[done] evasion data in $OUT"
