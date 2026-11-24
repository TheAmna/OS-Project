#!/usr/bin/env bash
# scripts/smoke_test.sh - 2-3 minute end-to-end check of the whole project.
# Use it right after cloning ("clean-run test"). It builds everything, runs a tiny
# version of every stage into data/smoke_*/ and writes tables/figures to results/smoke/.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
make -s all
DURATIONS="10" REPS=1 BURN_MS=500 OUT="$ROOT/data/smoke_main"    ./run_experiments.sh
OUT="$ROOT/data/smoke_benign"                                    ./collect_benign.sh 30
DURATION=10 REPS=1 BURN_MS=500 OUT="$ROOT/data/smoke_evasion"    evasion/run_evasion.sh
mkdir -p results/smoke
python3 analyze.py --main data/smoke_main --benign data/smoke_benign \
        --evasion data/smoke_evasion --out results/smoke > results/smoke/analyze.log 2>&1 || {
    mkdir -p results/smoke; python3 analyze.py --main data/smoke_main --benign data/smoke_benign \
        --evasion data/smoke_evasion --out results/smoke; }
echo
echo "SMOKE TEST PASSED. Tables and figures: results/smoke/"
ls results/smoke
