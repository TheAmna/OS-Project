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

## Problem Statment

When malware hides by sleeping before it attacks, how much of that sleep can a Linux defender observe, using only `/proc` or with root-level inspection? How many seconds before the process wakes can each sleep method be detected, at what false-positive rate and monitoring cost, and can an attacker who knows the detector evade it?

**Sub-questions**
1. **Observability:** for each sleep method, what does each observer see (another user, the same user, root)?
2. **Detection:** how many seconds of warning does each detector give before the process wakes?
3. **False positives:** how often do normal idle processes trigger an alert?
4. **Evasion and cost:** which adaptive tricks defeat each detector, and what do the detectors cost in CPU and memory?

## Motivation

Earlier defences against sleeping malware mostly work inside the sandbox, by skipping or speeding up sleeps ([Kolbitsch et al., CCS 2011](https://sites.cs.ucsb.edu/~chris/research/doc/ccs11_loops.pdf)), or they scan a sleeping implant's memory for injected code ([Hunt-Sleeping-Beacons](https://github.com/thefLink/Hunt-Sleeping-Beacons)). We asked a different question: can a live Linux host notice the *dormancy itself*, how early, and how often does it wrongly flag normal processes that also sleep, such as cron jobs and daemons?

## Methodology

| Step | What we do |
| --- | --- |
| 1. Test sleepers | C programs sleep 30 s or 180 s with `nanosleep`, `timerfd`, `futex`, `poll`, or a wait for a trigger file (control case), log their exact wake time, then run a bounded CPU burn |
| 2. Monitor | Samples every `/proc/<PID>/` about once per second (state, `wchan`, CPU ticks, I/O, parent, start time, timerfd remaining time) and writes CSV, run as three observers with different access |
| 3. Detectors | (a) naive "asleep longer than X s" rule, (b) "born dormant" multi-signal score, (c) small decision tree trained in Python and hard-coded in C, tested with leave-one-method-out |
| 4. Benign baseline | Real idle processes plus synthetic cron-like and polling sleepers, about one hour per machine |
| 5. Adaptive attacker | Chunked sleeps, decoy I/O and mimicked wait states, built against each detector |
| 6. Evaluation | Detection before wake, lead time (s), false positives per hour, monitor CPU and memory; 95% confidence intervals over 5 repetitions |

**Hypotheses**
- **H1:** How much of the remaining sleep can be recovered depends on the sleep primitive and on the observer's privilege.
- **H2:** The naive rule produces many false positives; a multi-signal score reduces them.
- **H3:** Adaptive sleeping (chunked sleeps, decoy I/O) defeats single-signal detectors.

## Work Packages

| Work package | Pair | Cross-checked by |
| --- | --- | --- |
| WP1: Test sleepers + benign workload | Amna + Adina | Ayesha + Emaan |
| WP2: The `/proc` monitor | Ayesha + Emaan | Amna + Adina |
| WP3: Detectors | Amna + Emaan | Ayesha + Adina |
| WP4: Adaptive attacks + evaluation | Ayesha + Adina | Amna + Emaan |

## Repository Structure

```
dormancy-under-the-microscope/
├── README.md                 # this file
├── Makefile                  # `make` builds all C programs; `make clean`
├── .gitignore                # binaries, data/raw/, __pycache__/
│
├── docs/
│   ├── proposal.pdf
│   ├── csv_formats.md        # the shared CSV formats every work package depends on
│   └── pilot_results.md      # which /proc files are readable in the Codespace
│
├── sleepers/                 # WP1
│   ├── common.c / common.h   # shared: ground-truth logging, CPU burn
│   ├── sleep_nanosleep.c
│   ├── sleep_timerfd.c
│   ├── sleep_futex.c
│   ├── sleep_poll.c
│   ├── sleep_trigger.c       # control case: waits for a file
│   └── benign/
│       ├── cron_like.c
│       └── polling_loop.c
│
├── monitor/                  # WP2
│   ├── monitor.c             # main loop: walk /proc once per second, write CSV
│   ├── proc_read.c / .h      # one function per /proc file (stat, wchan, io, fdinfo…)
│   ├── root_extras.c         # /proc/PID/syscall + /proc/PID/mem (root only)
│   └── pilot_check.sh        # checks which /proc files are readable
│
├── detectors/                # WP3
│   ├── detectors.c / .h      # (a) naive rule, (b) born-dormant score, (c) tree rules
│   ├── tree_rules.h          # generated from the trained tree
│   └── train_tree.py         # trains the tree offline, writes tree_rules.h
│
├── evasion/                  # WP4
│   ├── chunked_sleep.c
│   ├── decoy_io.c
│   └── mimicry_poll.c
│
├── scripts/
│   ├── run_experiments.sh    # every method × duration × 5 repetitions
│   ├── run_benign.sh         # one hour of normal-process data
│   └── run_evasion.sh
│
├── analysis/                 # WP4
│   ├── analyze.py            # joins alerts with ground truth, computes metrics
│   └── plots.py
│
├── data/
│   ├── raw/                  # monitor CSVs (gitignored, shared on Drive)
│   ├── ground_truth/         # sleeper wake-time logs
│   └── processed/            # small result tables
│
└── results/
    ├── tables/
    └── figures/
```


## Timeline

| Dates | Milestone |
| --- | --- |
| 11 – 12 Nov | Repo setup, first sleepers, `/proc` pilot |
| 13 – 15 Nov | All sleepers, monitor CSV for three observers, first detectors |
| 16 Nov | Code freeze for sleepers and monitor; benign data collection |
| 17 – 18 Nov | OS final exam (no project work) |
| 19 – 21 Nov | All detectors, full experiment runs, evasive sleepers |
| 22 – 23 Nov | Evasion experiments, analysis, figures |
| 24 – 25 Nov | Report writing |
| 26 Nov | Submission |


## References

1. C. Kolbitsch, E. Kirda, C. Kruegel. *The Power of Procrastination: Detection and Mitigation of Execution-Stalling Malicious Code.* ACM CCS 2011.
2. A. Küchler et al. *Does Every Second Count? Time-based Evolution of Malware Behavior in Sandboxes.* NDSS 2021.
3. A. Afianian et al. *Malware Dynamic Analysis Evasion Techniques: A Survey.* ACM Computing Surveys, 2019.
4. E. Cozzi et al. *Understanding Linux Malware.* IEEE S&P 2018.
5. F. Shahzad, M. Shahzad, M. Farooq. *In-execution dynamic malware analysis and detection by mining information in process control blocks of Linux OS.* Information Sciences, 2013.
6. D. Wagner, P. Soto. *Mimicry Attacks on Host-Based Intrusion Detection Systems.* ACM CCS 2002.
7. MITRE ATT&CK: [T1497.003 Time Based Evasion](https://attack.mitre.org/techniques/T1497/003/), [T1678 Delay Execution](https://attack.mitre.org/techniques/T1678/).
