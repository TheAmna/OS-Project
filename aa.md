# Amna’s Part: The Monitor, the Three Observers and the Benign Run

Project: **Watching Processes Sleep: How Much Can a /proc-Based Monitor Reveal About Dormant Linux Processes Before They Wake?**
Repository: https://github.com/TheAmna/OS-Project

---

## 1. My part in one sentence

I built and ran the **defender’s eyes**: a monitor that takes a snapshot of every process through `/proc` once per second, ran it as three users with different permissions, collected one hour of normal activity, and measured what each user could see and how much the monitor costs.

| # | What | File | Result |
|---|---|---|---|
| 1 | The monitor | `monitor/monitor.c` | the CSV files everything else reads |
| 2 | Running it as 3 observers | `scripts/common.sh` | `monitor_other.csv`, `monitor_same.csv`, `monitor_root.csv` |
| 3 | The 1-hour benign run | `collect_benign.sh` | `data/benign/` (false alarms + tree training) |
| 4 | The observability table | from the CSVs (via `analyze.py`) | Report Table II |
| 5 | The overhead measurement | inside `monitor.c` | Report Table IV |

I am also the **repo / README lead**.

---

## 2. Flowchart of my part

```mermaid
flowchart TD
    A["collect_benign.sh 3600<br/>starts 6 normal programs"] --> B["scripts/common.sh<br/>starts monitor.c 3 times"]
    B --> C1["Monitor as other<br/>(user nobody)"]
    B --> C2["Monitor as same<br/>(user codespace)"]
    B --> C3["Monitor as root<br/>(administrator)"]
    C1 --> D["Every second: read /proc of every PID<br/>write one CSV row per process"]
    C2 --> D
    C3 --> D
    D -->|"after 3600 s: stop signal"| E["Monitor writes .overhead file<br/>(its own CPU and memory)"]
    E --> F1["3 monitor CSVs<br/>→ Emaan’s detectors"]
    E --> F2["Observability table<br/>(Report Table II)"]
    E --> F3["Overhead table<br/>(Report Table IV)"]
```

How my part fits the whole project:

```
Ayesha’s test programs ──► MY monitor ×3 ──► CSV ──► Emaan’s detectors ──► alerts ──► Adina’s analyze.py ──► results
                            (+ MY 1-hour benign run)                                  (+ ground truth)
```

Everything after the monitor reads **my CSVs**.

---

## 3. Basic terms

**`/proc`**: a special folder in Linux. Every running process has a numbered sub-folder (its PID), e.g. `/proc/32108/`, full of small text files describing it. The files are not stored on disk: the kernel creates their contents at the moment someone reads them.

**PID**: process ID, the unique number Linux gives each running program.

**`.sh` file (shell script)**: a plain text file containing a list of terminal commands that Linux runs one after another. A `.txt` holds text to read, a `.csv` holds data in a table, and a `.sh` holds **commands to run**. Like a recipe: instead of typing 20 commands, you run one file (`bash file.sh` or `./file.sh`, which needs `chmod +x` first).

- `collect_benign.sh`: runs the one-hour benign experiment.
- `scripts/common.sh`: a toolbox of shared commands (start/stop the monitors, copy files) used by all the other scripts.

**CSV**: a table saved as text; one line per row, columns separated by commas.

---

## 4. The six normal (benign) programs

Not random: two harmless programs from `sleepers/` (written by Ayesha), each started **3 times** with different timings, so they behave like real background programs that also sleep a lot.

| Program | What it does | Started with periods of |
|---|---|---|
| `benign_cron_like` | sleeps, wakes, does a short job (~200 ms), sleeps again, repeats; like a scheduled task | 10 s, 45 s, 120 s |
| `benign_polling_loop` | wakes regularly, reads a few bytes (“anything new?”), sleeps again; like a program checking for messages | 0.25 s, 1 s, 5 s |

They ran alongside everything that is always in a Codespace: terminals, the VS Code server and its helpers, and a background loop that starts a new `sleep 1` process every second.

**Purpose:** to check whether the detectors wrongly flag **normal programs that also sleep**. No fake sleeping programs ran during this hour, so every alert on this data is a false alarm.

---

## 5. The three observers (who the monitor runs as)

On Linux every running program belongs to a user account, and Linux decides what it may read based on that account. I ran the **same monitor program three times at the same moment**, under three accounts:

| Name in report | Linux account | Who it is | How it was started | Power |
|---|---|---|---|---|
| **other** | `nobody` | built-in account with no rights; owns nothing | `sudo runuser -u nobody -- monitor …` | **stranger**: only public basics about other users’ processes |
| **same** | `codespace` | my normal account; the sleeping programs also run as `codespace`, so it is their **owner** | `monitor …` | can look at its own processes, but not inside their memory |
| **root** | `root` | the administrator | `sudo monitor …` | can do anything, including reading another process’s memory |

`sudo` = run as administrator; `runuser -u nobody` = then switch to the user `nobody`.

Analogy: a sleeping process is someone asleep in flat 5.
- **Neighbour** (other): sees the lights are off.
- **Flat owner** (same): goes in and sees the alarm clock.
- **Building manager** (root): reads the time the alarm is set for.

---

## 6. What the monitor does (`monitor/monitor.c`)

**Every second:**
1. Open `/proc` and list every numbered folder (one per process).
2. For each process, read its files: `stat`, `status`, `wchan`, `io`, `exe`, `cmdline`, the open-file list (`fd`) and `fdinfo`; as root also `syscall` and `mem`.
3. Write **one CSV row** per process. Anything it is not allowed to read is written as **−1** (or `-` for text).
4. Wait until the next whole second (absolute timing, so it never drifts) and repeat.

**The clever root-only part:** `/proc/PID/syscall` shows which sleep call the process is blocked in and its arguments. For calls like `nanosleep`, the sleep length is stored at a memory address, so root opens `/proc/PID/mem`, jumps to that address and reads 16 bytes: `{seconds, nanoseconds}`. That gives the exact requested sleep length, e.g. `20000` ms.

**Storing:** the CSV is opened once at the start; each second’s rows are appended and saved (flushed) to disk.

**Stopping:**
1. I ran `./collect_benign.sh 3600`: **3600 is the number of seconds** to collect.
2. The script starts everything, then runs `sleep 3600` (waits one hour).
3. It then calls `stop_monitors` (in `common.sh`), which sends each monitor a **stop signal (SIGTERM)**, the same as pressing Ctrl+C.
4. In `monitor.c` the signal sets a flag (`g_stop = 1`); the loop finishes the current snapshot, writes the `.overhead` file and closes the CSV.
5. The script stops the 6 normal programs, copies the CSVs to `data/benign/`, and runs the detectors.

The message `Session terminated, killing shell... ...killed.` is step 3: harmless.
The monitor can also stop itself after a set time with `-t` (e.g. `-t 8` = 8 seconds).

---

## 7. The CSV columns (26 per row)

### A. When and who
| Column | Meaning | Example |
|---|---|---|
| `ts` | time of the snapshot (Unix seconds) | `1795429036.959` |
| `observer` | which monitor wrote the row | `root` |
| `pid` | process ID | `32108` |
| `ppid` | parent’s PID (which process started it) | `32050` |
| `comm` | short process name (max 15 characters) | `nanosleep_sleep` |
| `uid` | owner’s user number | `1000` (codespace) |

### B. Is it sleeping? (`stat`)
| Column | Meaning |
|---|---|
| `state` | **S** = sleeping, **R** = running, **D** = waiting on disk |
| `utime` | CPU time running its own code, in ticks (1 tick = 10 ms) |
| `stime` | CPU time the kernel spent working for it, in ticks |
| `start_ticks` | start time in ticks since the computer booted |
| `start_epoch` | the same start time as a normal clock time |
| `nthreads` | number of threads |

A dormant process shows `state = S` and `utime = stime = 0` for many seconds.

### C. Giving up the CPU (`status`)
| Column | Meaning |
|---|---|
| `vol_ctxt` | voluntary context switches: times it gave up the CPU itself (e.g. went to sleep) |
| `nonvol_ctxt` | involuntary context switches: times the kernel forced it off the CPU |

### D. `wchan`, what it is waiting in
**wchan = “wait channel”**: the name of the **kernel function the process is stuck inside** while it sleeps. It tells you **why** it is sleeping.

| wchan | Means |
|---|---|
| `hrtimer_nanosleep` | waiting on a timer (plain sleep) |
| `do_epoll_wait` | waiting for events (used by timerfd) |
| `futex_do_wait` | waiting on a lock |
| `poll_schedule_timeout` | waiting in `poll` with a timeout |
| `inotify_read` | waiting for a file event (trigger_file) |
| `0` or `-` | not allowed to see, or not sleeping |

Analogy: `state = S` says someone is in a waiting room; `wchan` says **which** waiting room (the dentist’s = a timer; the post office’s = waiting for a parcel).

### E. Activity and location
| Column | From | Meaning |
|---|---|---|
| `rchar`, `wchar` | `io` | bytes read / written (incl. terminal and pipes) |
| `syscr`, `syscw` | `io` | number of read / write calls |
| `read_bytes`, `write_bytes` | `io` | bytes actually read from / written to disk |
| `exe` | `exe` | **real** program file path, e.g. `/tmp/sleepmon/nanosleep_sleeper`; cannot be faked |
| `cmd0` | `cmdline` | first word of the start command; **can** be faked by the program |

### F. When will it wake?
| Column | From | Meaning |
|---|---|---|
| `timerfd_ms` | `fd` + `fdinfo` | time left on an alarm clock (timerfd), in ms; counts down |
| `syscall_nr` | `syscall` | number of the system call it is blocked in (e.g. 230 = `clock_nanosleep`); `-2` = running now |
| `sleep_req_ms` | `syscall` + `mem` | how long it **asked** to sleep, in ms (e.g. `20000` = 20 s) |

**−1 anywhere** = that observer was **not allowed** to read the file (not zero).

---

## 8. What each observer could see, and why

### Results (Report Table II)
| Program | Other user | Same user (adds) | Root (adds) |
|---|---|---|---|
| nanosleep, futex, poll | asleep, CPU used | what it waits on, I/O, file path | system call, **sleep length** |
| timerfd | asleep, CPU used | + **time left on alarm** | system call |
| trigger_file | asleep, CPU used | what it waits on, I/O, file path | system call |

| Observer | Could read | Could NOT read | What it learns |
|---|---|---|---|
| other | `stat`, `status`, `cmdline` | `wchan`, `io`, `exe`, `fd`/`fdinfo`, `syscall`, `mem` | “It’s asleep and idle.” |
| same | + `wchan`, `io`, `exe`, `fd`/`fdinfo` | `syscall`, `mem` | “It waits on a timer, lives in /tmp, (timerfd) wakes in 14 s.” |
| root | everything | nothing | “It asked to sleep exactly 20 s.” |

### Why
Linux protects process details with the same checks it uses for **debuggers** (*ptrace* checks), at two levels:

| Level | Needed for | Who passes |
|---|---|---|
| **“Read” access** (look at it) | `wchan`, `io`, `exe`, `fd`, `fdinfo` | the owner (same user) and root |
| **“Attach” access** (look inside it, like a debugger) | `syscall`, `mem` | only root |

- **Stranger sees almost nothing:** Linux hides other users’ process details because they can leak secrets (Jana & Shmatikov, *Memento*, learned which websites someone visited from another user’s memory numbers). For `wchan` it shows `0` instead of refusing.
- **Owner can’t read `syscall`/`mem`:** the Codespace runs the Yama security module with **`ptrace_scope = 1`**, which only lets a process attach to **its own children**. The monitor did not start the sleeping program (the script did), so it is blocked. This stops malware from reading the memory of your other programs (e.g. passwords in a browser).
- **Root sees everything:** it has the capability `CAP_SYS_PTRACE`, which bypasses these checks.
- **timerfd exception:** the alarm’s time left is in `fdinfo`, which needs only “read” access, so the owner knows the exact wake time without root.
- **trigger_file limit:** no timer, so nobody (not even root) can predict when it wakes.

**Takeaway: more permission, more visibility.**

---

## 9. My numbers

**Benign run (1 hour):**
- 3,603 snapshots (one per second, none missed)
- about 119,000 rows per observer (~33 processes per snapshot)
- 17–23 MB per CSV
- Used for: false alarms (naive rules: 23–29 per hour; born-dormant and tree: 0) and training Emaan’s decision tree.

**Overhead (Report Table IV):**
| Observer | CPU % (1 h run) | CPU % mean of 3 runs [95 % CI] | Peak memory |
|---|---|---|---|
| other | 0.22 | 0.27 [0.16, 0.39] | 1.76 MB |
| same | 0.46 | 0.51 [0.40, 0.61] | 1.93 MB |
| root | 0.50 | 0.56 [0.41, 0.72] | 1.98 MB |

CPU % = CPU seconds used ÷ total seconds × 100 (root: 17.8 s ÷ 3,602 s = 0.50 %).
Root costs about twice as much because it is allowed to open extra files for every process (`fd`, `syscall`, `mem`), so it does more work each second.
**Takeaway: the defender is very cheap.**

---

## 10. Likely viva questions

| Question | Short answer |
|---|---|
| What is `/proc`? | A pseudo-filesystem: the kernel shows each process’s information as text files, created when read. |
| What does your monitor do? | Every second it reads `/proc` for every process and writes one CSV row per process. |
| Why once per second? | A trade-off between cost and precision; it gives ±1 s error on warning times. |
| Why run it three times? | To measure what each permission level can see: same program, same moment. |
| What does −1 mean? | That observer wasn’t allowed to read that file. |
| What is `wchan`? | The kernel function a sleeping process is waiting in; it shows why it sleeps (timer, lock, file). |
| How does root get the sleep length? | Reads `/proc/PID/syscall` for the memory address, then 16 bytes at that address in `/proc/PID/mem`. |
| Why can’t the owner read `syscall`? | It needs “attach” access, and Yama `ptrace_scope = 1` only allows that for a process’s children (or root). |
| How does the monitor stop? | The script waits 3600 s, then sends SIGTERM; the monitor finishes its snapshot, writes `.overhead` and closes the CSV. |
| Why the benign run? | To count false alarms and give the tree examples of normal behaviour. |
| How cheap is it? | Under 0.6 % of one CPU and about 2 MB of memory. |
| Limitations? | 1-second sampling; only the main thread is read; x86-64 only; one machine and one hour of normal data. |

**One-line summary for the viva:**
> “Linux guards process information with two levels of ptrace permission: ‘read’, which the owner has, and ‘attach’, which only root has under Yama `ptrace_scope = 1`. So a stranger sees only that a process is asleep, the owner sees why and where it waits, and only root can read its memory to learn exactly how long it will sleep, all for under 0.6 % CPU.”
