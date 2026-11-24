#!/usr/bin/env bash
# scripts/common.sh - shared helpers, sourced by run_experiments.sh,
# collect_benign.sh and evasion/run_evasion.sh. Not meant to be run directly.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="$ROOT/bin"
WORK="${WORK:-/tmp/sleepmon}"        # where the fake-malware binaries run from
MON="$BIN/monitor"
OBSERVERS="other same root"
MON_PIDS=()
MON_STOPPED=0

# Run a command as root / as the unprivileged user "nobody" (the "other user" observer).
as_root()  { if [ "$(id -u)" -eq 0 ]; then "$@"; else sudo "$@"; fi; }
as_other() { if [ "$(id -u)" -eq 0 ]; then runuser -u nobody -- "$@"; else sudo runuser -u nobody -- "$@"; fi; }

build_all() { make -C "$ROOT" -s all; }

# Copy the sleepers into /tmp (a typical malware drop location, which is one of
# the signals the born-dormant detector uses) and into ~/.cache (a "clean" path
# used by the evasion experiments). Make sure 'nobody' can run the monitor.
prepare_work() {
    mkdir -p "$WORK"; chmod 1777 "$WORK"
    mkdir -p "$HOME/.cache/sleepmon"
    for f in nanosleep_sleeper timerfd_sleeper futex_sleeper poll_sleeper \
             trigger_file_sleeper chunked_sleep decoy_io mimic_daemon; do
        cp "$BIN/$f" "$WORK/$f"
        cp "$BIN/$f" "$HOME/.cache/sleepmon/$f"
    done
    if ! as_other test -x "$MON" 2>/dev/null; then
        echo "[info] user 'nobody' cannot execute $MON; installing a copy in /usr/local/bin"
        as_root install -m 755 "$MON" /usr/local/bin/sleepmon-monitor
        MON=/usr/local/bin/sleepmon-monitor
    fi
}

# Start the monitor three times: as another user, as the same user, as root.
start_monitors() {
    rm -f "$WORK"/out_*.csv "$WORK"/out_*.csv.overhead
    MON_PIDS=(); MON_STOPPED=0
    for obs in $OBSERVERS; do
        out="$WORK/out_$obs.csv"
        case "$obs" in
            other) as_other "$MON" -l other -o "$out" -i 1 & MON_PIDS+=($!) ;;
            same)  "$MON" -l same -o "$out" -i 1 &           MON_PIDS+=($!) ;;
            root)  as_root "$MON" -l root -o "$out" -i 1 &   MON_PIDS+=($!) ;;
        esac
    done
    sleep 2
    echo "[info] monitors running (other, same, root)"
}

# Stop the monitors and copy their CSVs (+ overhead files) to directory $1.
stop_monitors() {
    local dest="$1"
    [ "$MON_STOPPED" -eq 1 ] && return 0
    MON_STOPPED=1
    for obs in $OBSERVERS; do as_root pkill -TERM -f "monitor -l $obs -o" 2>/dev/null || true; done
    wait "${MON_PIDS[@]}" 2>/dev/null || true
    sleep 1
    mkdir -p "$dest"
    for obs in $OBSERVERS; do
        cp "$WORK/out_$obs.csv" "$dest/monitor_$obs.csv" 2>/dev/null || echo "[warn] no output for observer $obs"
        cp "$WORK/out_$obs.csv.overhead" "$dest/monitor_$obs.csv.overhead" 2>/dev/null || true
    done
    echo "[info] monitor CSVs copied to $dest"
}

GT_HEADER_LINE="run_id,method,variant,duration_s,rep,pid,start_epoch,wake_epoch,burn_end_epoch,wakeups,cpu_ms_pre_wake,param"

# Kill leftover background processes started by a batch (hung sleepers).
kill_leftovers() {
    for p in "$@"; do kill -0 "$p" 2>/dev/null && kill "$p" 2>/dev/null || true; done
    wait "$@" 2>/dev/null || true
}
