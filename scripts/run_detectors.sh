#!/usr/bin/env bash
# Run all detectors on every monitor_<observer>.csv inside a data directory.
#   scripts/run_detectors.sh data/main [extra detectors options, e.g. -n 5,10,30]
set -euo pipefail
DIR="${1:?usage: scripts/run_detectors.sh <data dir> [detectors options]}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
shift || true
for obs in other same root; do
    f="$DIR/monitor_$obs.csv"
    [ -f "$f" ] || continue
    "$ROOT/bin/detectors" -i "$f" -o "$DIR/alerts_$obs.csv" -f "$DIR/features_$obs.csv" "$@"
    echo "[detectors] $f -> $DIR/alerts_$obs.csv"
done
