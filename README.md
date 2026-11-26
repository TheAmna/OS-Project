# Catching Sleeping Malware: Detecting Dormant Processes on Linux via /proc

Operating Systems course project: measuring how much of a malware sleep a Linux defender can see.

## Team Members
- [Adina Naveed](https://github.com/adinanaveed)
- Ayesha Imran
- [Amna Ali](https://github.com/TheAmna)
- Emaan Asad

## Project Overview

Malware often sleeps for minutes before attacking, so that sandboxes and scanners with short time limits give up and mark it as safe ([MITRE ATT&CK T1497.003](https://attack.mitre.org/techniques/T1497/003/) and [T1678 Delay Execution](https://attack.mitre.org/techniques/T1678/)). A sleeping process is not invisible, though: the Linux kernel still tracks it, and `/proc` exposes what the kernel knows.

This is a measurement study, not a new attack. We wrote harmless programs that sleep using five different Linux primitives and then run a short CPU burn. We built a monitor in C that watches every process through `/proc`, and three detectors that try to flag the sleeper **before it wakes up**.

Everything runs in a GitHub Codespace (Linux, x86-64). The "malware" in this project is **harmless**: a program that sleeps, burns the CPU for a bounded time (default 2 s), writes one row to a CSV and exits. Nothing touches the network or any other system.

## Problem Statement

When malware hides by sleeping before it attacks, how much of that sleep can a Linux defender observe, using only `/proc` or with root-level inspection? How many seconds before the process wakes can each sleep method be detected, at what false-positive rate and monitoring cost, and can an attacker who knows the detector evade it?

## Key Results

Measured in one GitHub Codespace (Ubuntu 24.04.5, kernel 6.8, 2 vCPUs, 7.8 GiB RAM): 50 main runs, 1 hour of benign activity, 36 evasion runs.

| Question | Answer |
|---|---|
| What can each observer see? | **Other user:** only that the process is asleep and its CPU use. **Same user:** also what it waits on (`wchan`), its I/O, its program path, and the time left on a `timerfd`. **Root:** also the system call and the exact requested sleep length (read from `/proc/PID/mem`). The `trigger_file` program (no timer) cannot be timed by anyone. |
| How early is it caught? | The born-dormant score and the decision tree flagged every test program within 1–4 s of falling asleep (e.g. ~29 s of warning on a 30-s sleep). Naive rules fire only after their threshold `X`. |
| False alarms? | Naive rules: 23–29 per hour. Born-dormant score and tree: 0 in one hour (the tree was trained on that same data). |
| Cost of the defender? | Under 0.6 % of one CPU and about 2 MB of memory (root costs about twice as much as the other user). |
| Can an attacker evade it? | Yes. The trained tree reduced to "is the program in `/tmp`?". Moving the binary to `~/.cache` evaded both strong detectors, and 50-ms chunked sleeps evaded every naive rule at only 0.6 % CPU cost to the attacker. |

Full tables and figures are in `results/`; the report explains them.

## 1. Quick Start (clean-run test, about 3 minutes)

```bash
git clone https://github.com/TheAmna/OS-Project.git && cd OS-Project
pip install -r requirements.txt        # pandas, numpy, scipy, scikit-learn, matplotlib
bash scripts/smoke_test.sh             # builds everything and runs a tiny version of every stage
```

If it ends with `SMOKE TEST PASSED`, every part of the project works on your machine. The output
of the tiny run is in `results/smoke/`.

Requirements: `gcc`, `make`, `python3`, and either root or passwordless `sudo` (the monitor is run as
root and as the user `nobody`). Codespaces provides all of this.

## 2. Full Experiment (in this order)

| Step | Command | Time | Output |
|---|---|---|---|
| 1. Build | `make` | seconds | `bin/` |
| 2. Main experiment | `./run_experiments.sh` | ~20 min | `data/main/` |
| 3. Benign baseline (run on **each** machine) | `./collect_benign.sh 3600` | 1 h | `data/benign/` |
| 4. Train the decision tree | `python3 detectors/train_tree.py --main data/main --benign data/benign` | seconds | `detectors/tree_rules.h`, `results/lomo_results.csv` |
| 5. Rebuild + re-run detectors | `make && scripts/run_detectors.sh data/main && scripts/run_detectors.sh data/benign` | seconds | `alerts_*.csv` |
| 6. Evasion experiment | `evasion/run_evasion.sh` | ~3 min | `data/evasion/` |
| 7. Analysis | `python3 analyze.py` | seconds | `results/` |

Useful variants: `DURATIONS="30" REPS=2 ./run_experiments.sh` (quick run),
`OUT=data/benign_machine2 ./collect_benign.sh 3600` (second machine; pass it to
`analyze.py --benign data/benign data/benign_machine2`).
Run the evasion experiment after step 4/5 so the detectors include the trained tree.


### 4.6 Analysis (`analyze.py`)

| Metric | How it is computed |
|---|---|
| Detected before wake | 1 if a detector's first alert for that PID has `alert_ts <= wake_epoch` |
| Lead time (s) | `wake_epoch - first_alert_ts`, only when positive; sampling error +-1 s |
| False positives | alerts on benign data per hour and per 100 processes (our own monitors are excluded) |
| Overhead | monitor CPU % and max memory (MB), mean with 95 % CI |

Statistics: means with 95 % t-confidence intervals across repetitions; Wilson 95 % intervals for detection
rates; exact Poisson 95 % intervals for false-positive counts.

Outputs in `results/`: `detection_summary.csv` (every cell of method x duration x observer x detector),
`detection_runs.csv` (per run), `observability_table.md` + `observability_detail.csv`, `false_positives.csv`,
`overhead.csv`, `lomo_results.csv`, `evasion_summary.csv`, `evasion_cost.csv`, and figures `fig_detection_rate.png`,
`fig_lead_time_<dur>s.png`, `fig_false_positives.png`, `fig_evasion.png`.

## 5. Known Limitations

- **1-second sampling:** states are sampled, so lead times have +-1 s error and anything shorter than a second can be missed.
- **x86-64 only:** syscall numbers in `is_sleep_syscall` (detectors.c) and the `SYS_*` macros in the monitor assume x86-64.
- **Kernel-dependent:** `wchan` function names and whether `wchan`/`syscall` are readable depend on the kernel and its
  settings; the observability table reports what the Codespace actually allowed.
- **Origin signal is easy:** all test sleepers run from `/tmp`, so the `origin` signal is strong; that is why the tree is also
  evaluated without it and why the evasion runs include a `home` placement.
- **Spoofable inputs:** `cmd0` (argv[0]) and `comm` can be changed by the attacker; `exe` cannot, but is only readable for the same user and root.
- **Idle long-running processes** (shells, the VS Code server) look like sleepers to the naive rule; this is what the false-positive measurement quantifies.
- Data from a one-hour benign run covers only the processes that ran on that machine in that hour.

## 6. Troubleshooting

- `make` fails: install `gcc` and `make` (`sudo apt-get install build-essential`).
- The message `Session terminated, killing shell...` when a run ends is harmless: it is the `runuser`/`sudo` wrapper of a monitor being stopped.
- `sudo: command not found` / permission errors: run the scripts as root, or install `sudo`.
- `nobody cannot execute bin/monitor`: the script installs a copy at `/usr/local/bin/sleepmon-monitor` automatically.
- Old results in `data/main` are moved to `data/main.old.<timestamp>` before a new run.
- Large CSVs: monitor CSVs of a one-hour run can be tens of MB; `gzip` them or commit only `results/` if the repository gets too big.
