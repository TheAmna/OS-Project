/*
 * monitor.c - the defender's eyes.
 *
 * Walks /proc/<PID>/ about once per second and writes one CSV row per process
 * per sample. Whatever the observer is NOT allowed to read is written as -1
 * (numbers) or "-" (text), so the same program can be run as three observers:
 *     other user | same user as the target | root
 *
 * Build:  gcc -O2 -Wall -o bin/monitor monitor/monitor.c
 * Run:    bin/monitor -l root -o out.csv -i 1 [-t total_seconds]
 * Stop:   Ctrl-C or SIGTERM (an overhead summary is written to out.csv.overhead)
 *
 * CSV columns (see README):
 * ts,observer,pid,ppid,uid,comm,state,start_ticks,start_epoch,utime,stime,
 * nthreads,vol_ctxt,nonvol_ctxt,wchan,rchar,wchar,syscr,syscw,read_bytes,
 * write_bytes,exe,cmd0,timerfd_ms,syscall_nr,sleep_req_ms
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;
static long g_hz = 100;
static double g_btime = 0;
static pid_t g_self;

static void on_signal(int sig) { (void)sig; g_stop = 1; }

static double now_epoch(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

static double mono_s(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

/* Read a small /proc file into buf. Returns bytes read or -1 (e.g. EACCES). */
static int read_small(const char *path, char *buf, size_t n)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t r = read(fd, buf, n - 1);
    close(fd);
    if (r < 0) return -1;
    buf[r] = '\0';
    return (int)r;
}

/* Make a string safe for our comma-separated, one-line-per-row format. */
static void sanitize(char *s)
{
    for (; *s; s++)
        if (*s == ',' || *s == '\n' || *s == '\r' || !isprint((unsigned char)*s))
            *s = '_';
}

static void read_boot_time(void)
{
    char buf[8192];
    if (read_small("/proc/stat", buf, sizeof buf) > 0) {
        char *p = strstr(buf, "\nbtime ");
        if (p) g_btime = atof(p + 7);
    }
    long h = sysconf(_SC_CLK_TCK);
    if (h > 0) g_hz = h;
}

/* Read a struct timespec (two 64-bit values) from another process's memory. */
static int read_remote_timespec(pid_t pid, unsigned long addr, long long *sec, long long *nsec)
{
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/mem", (int)pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    long long v[2];
    ssize_t r = pread(fd, v, sizeof v, (off_t)addr);
    close(fd);
    if (r != (ssize_t)sizeof v) return -1;
    *sec = v[0];
    *nsec = v[1];
    return 0;
}

static long ts_to_ms(long long s, long long ns) { return (long)(s * 1000 + ns / 1000000); }

/* Remaining time until an ABSOLUTE timespec on clock `clk`, in ms. */
static long abs_to_remaining_ms(clockid_t clk, long long s, long long ns)
{
    struct timespec now;
    if (clock_gettime(clk, &now) != 0) return -1;
    long long diff_ms = (s - now.tv_sec) * 1000 + (ns - now.tv_nsec) / 1000000;
    return diff_ms < 0 ? 0 : (long)diff_ms;
}

/*
 * ROOT-ONLY EXTRA: /proc/PID/syscall tells which syscall the process is
 * blocked in and its raw arguments. For pointer arguments (struct timespec)
 * we read the value out of /proc/PID/mem to recover the requested sleep time.
 */
static void read_syscall(pid_t pid, int *nr, long *req_ms)
{
    char path[64], buf[256];
    *nr = -1;
    *req_ms = -1;
    snprintf(path, sizeof path, "/proc/%d/syscall", (int)pid);
    if (read_small(path, buf, sizeof buf) <= 0) return;
    if (strncmp(buf, "running", 7) == 0) { *nr = -2; return; }

    long long n;
    unsigned long a[6] = {0};
    if (sscanf(buf, "%lld %lx %lx %lx %lx %lx %lx", &n,
               &a[0], &a[1], &a[2], &a[3], &a[4], &a[5]) < 1)
        return;
    *nr = (int)n;
    if (n < 0) return;

    long long s, ns;
#ifdef SYS_nanosleep
    if (n == SYS_nanosleep) {                       /* (req, rem)            */
        if (a[0] && read_remote_timespec(pid, a[0], &s, &ns) == 0) *req_ms = ts_to_ms(s, ns);
        return;
    }
#endif
#ifdef SYS_clock_nanosleep
    if (n == SYS_clock_nanosleep) {                 /* (clk, flags, req, rem) */
        if (a[2] && read_remote_timespec(pid, a[2], &s, &ns) == 0)
            *req_ms = (a[1] & 1 /* TIMER_ABSTIME */)
                ? abs_to_remaining_ms((clockid_t)a[0], s, ns) : ts_to_ms(s, ns);
        return;
    }
#endif
#ifdef SYS_poll
    if (n == SYS_poll) {                            /* (fds, nfds, timeout_ms) */
        int t = (int)a[2];
        *req_ms = t < 0 ? -1 : t;
        return;
    }
#endif
#ifdef SYS_ppoll
    if (n == SYS_ppoll) {                           /* (fds, nfds, tmo_ts, ...) */
        if (a[2] && read_remote_timespec(pid, a[2], &s, &ns) == 0) *req_ms = ts_to_ms(s, ns);
        return;
    }
#endif
#ifdef SYS_epoll_wait
    if (n == SYS_epoll_wait) {                      /* (epfd, ev, max, timeout_ms) */
        int t = (int)a[3];
        *req_ms = t < 0 ? -1 : t;
        return;
    }
#endif
#ifdef SYS_epoll_pwait
    if (n == SYS_epoll_pwait) {
        int t = (int)a[3];
        *req_ms = t < 0 ? -1 : t;
        return;
    }
#endif
#ifdef SYS_epoll_pwait2
    if (n == SYS_epoll_pwait2) {                    /* (epfd, ev, max, timespec*) */
        if (a[3] && read_remote_timespec(pid, a[3], &s, &ns) == 0) *req_ms = ts_to_ms(s, ns);
        return;
    }
#endif
#ifdef SYS_futex
    if (n == SYS_futex) {                           /* (uaddr, op, val, timeout*) */
        int cmd = (int)(a[1] & 127);
        if (a[3] && read_remote_timespec(pid, a[3], &s, &ns) == 0) {
            if (cmd == 0 /* FUTEX_WAIT: relative */) *req_ms = ts_to_ms(s, ns);
            else if (cmd == 9 /* FUTEX_WAIT_BITSET: absolute */)
                *req_ms = abs_to_remaining_ms((a[1] & 256) ? CLOCK_REALTIME : CLOCK_MONOTONIC, s, ns);
        }
        return;
    }
#endif
}

/* Remaining time of the first armed timerfd, from /proc/PID/fdinfo/N. */
static long read_timerfd_ms(pid_t pid)
{
    char dirpath[64];
    snprintf(dirpath, sizeof dirpath, "/proc/%d/fd", (int)pid);
    DIR *d = opendir(dirpath);
    if (!d) return -1;                              /* not allowed to look */
    long best = -1;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] == '.') continue;
        char lp[512], target[128];
        snprintf(lp, sizeof lp, "%s/%s", dirpath, e->d_name);
        ssize_t r = readlink(lp, target, sizeof target - 1);
        if (r <= 0) continue;
        target[r] = '\0';
        if (strcmp(target, "anon_inode:[timerfd]") != 0) continue;

        char ip[512], info[1024];
        snprintf(ip, sizeof ip, "/proc/%d/fdinfo/%s", (int)pid, e->d_name);
        if (read_small(ip, info, sizeof info) <= 0) continue;
        char *p = strstr(info, "it_value: (");
        long long s, ns;
        if (p && sscanf(p, "it_value: (%lld, %lld)", &s, &ns) == 2) {
            long ms = ts_to_ms(s, ns);
            if (ms > 0 && (best < 0 || ms < best)) best = ms;
        }
    }
    closedir(d);
    return best;
}

static long parse_kv(const char *buf, const char *key)
{
    const char *p = strstr(buf, key);
    return p ? atol(p + strlen(key)) : -1;
}

/* Sample one process and print one CSV row. Returns 1 if a row was written. */
static int sample_process(FILE *out, double ts, const char *observer, pid_t pid)
{
    char path[64], buf[8192];

    /* ---- /proc/PID/stat : readable by everyone ---- */
    snprintf(path, sizeof path, "/proc/%d/stat", (int)pid);
    if (read_small(path, buf, sizeof buf) <= 0) return 0;
    char *lp = strrchr(buf, ')');
    char *fp = strchr(buf, '(');
    if (!lp || !fp) return 0;
    char comm[64];
    size_t clen = (size_t)(lp - fp - 1);
    if (clen >= sizeof comm) clen = sizeof comm - 1;
    memcpy(comm, fp + 1, clen);
    comm[clen] = '\0';
    sanitize(comm);

    char state = '?';
    int ppid = -1;
    unsigned long utime = 0, stime = 0;
    long nthreads = 0;
    unsigned long long starttime = 0;
    if (sscanf(lp + 2, "%c %d %*d %*d %*d %*d %*u %*u %*u %*u %*u %lu %lu "
                       "%*d %*d %*d %*d %ld %*d %llu",
               &state, &ppid, &utime, &stime, &nthreads, &starttime) < 6)
        return 0;
    if (ppid == 2 || pid == 2) return 0;            /* skip kernel threads */

    double start_epoch = g_btime + (double)starttime / (double)g_hz;

    /* ---- /proc/PID/status : uid + context switches ---- */
    long uid = -1, vol = -1, nonvol = -1;
    snprintf(path, sizeof path, "/proc/%d/status", (int)pid);
    if (read_small(path, buf, sizeof buf) > 0) {
        uid = parse_kv(buf, "\nUid:");
        vol = parse_kv(buf, "\nvoluntary_ctxt_switches:");
        nonvol = parse_kv(buf, "\nnonvoluntary_ctxt_switches:");
    }

    /* ---- wchan : kernel function the process sleeps in ---- */
    char wchan[64] = "-";
    snprintf(path, sizeof path, "/proc/%d/wchan", (int)pid);
    int w = read_small(path, buf, sizeof buf);
    if (w > 0) {
        snprintf(wchan, sizeof wchan, "%.63s", buf);
        sanitize(wchan);
    }

    /* ---- io : same user (or root) only ---- */
    long rchar = -1, wchar = -1, syscr = -1, syscw = -1, rbytes = -1, wbytes = -1;
    snprintf(path, sizeof path, "/proc/%d/io", (int)pid);
    if (read_small(path, buf, sizeof buf) > 0) {
        rchar = parse_kv(buf, "rchar: ");
        wchar = parse_kv(buf, "wchar: ");
        syscr = parse_kv(buf, "syscr: ");
        syscw = parse_kv(buf, "syscw: ");
        rbytes = parse_kv(buf, "read_bytes: ");
        wbytes = parse_kv(buf, "write_bytes: ");
    }

    /* ---- executable path + first argument ---- */
    char exe[256] = "-", cmd0[256] = "-";
    snprintf(path, sizeof path, "/proc/%d/exe", (int)pid);
    ssize_t el = readlink(path, exe, sizeof exe - 1);
    if (el > 0) { exe[el] = '\0'; sanitize(exe); } else strcpy(exe, "-");
    snprintf(path, sizeof path, "/proc/%d/cmdline", (int)pid);
    int cl = read_small(path, buf, sizeof buf);
    if (cl > 0 && buf[0]) { snprintf(cmd0, sizeof cmd0, "%.255s", buf); sanitize(cmd0); }

    /* ---- timerfd remaining time + root extras ---- */
    long tfd_ms = read_timerfd_ms(pid);
    int sys_nr;
    long req_ms;
    read_syscall(pid, &sys_nr, &req_ms);

    fprintf(out,
        "%.3f,%s,%d,%d,%ld,%s,%c,%llu,%.2f,%lu,%lu,%ld,%ld,%ld,%s,"
        "%ld,%ld,%ld,%ld,%ld,%ld,%s,%s,%ld,%d,%ld\n",
        ts, observer, (int)pid, ppid, uid, comm, state, starttime, start_epoch,
        utime, stime, nthreads, vol, nonvol, wchan,
        rchar, wchar, syscr, syscw, rbytes, wbytes, exe, cmd0,
        tfd_ms, sys_nr, req_ms);
    return 1;
}

int main(int argc, char **argv)
{
    const char *out_path = "monitor.csv", *label = "same";
    double interval = 1.0, total = 0;
    int o;
    while ((o = getopt(argc, argv, "o:l:i:t:h")) != -1) {
        switch (o) {
        case 'o': out_path = optarg; break;
        case 'l': label = optarg; break;
        case 'i': interval = atof(optarg); break;
        case 't': total = atof(optarg); break;
        default:
            fprintf(stderr,
                "usage: %s [-o out.csv] [-l other|same|root] [-i seconds] [-t total_seconds]\n",
                argv[0]);
            return 2;
        }
    }
    if (interval <= 0.05) interval = 0.05;

    FILE *out = fopen(out_path, "w");
    if (!out) { perror("fopen output"); return 1; }
    static char iobuf[1 << 16];
    setvbuf(out, iobuf, _IOFBF, sizeof iobuf);
    fprintf(out, "ts,observer,pid,ppid,uid,comm,state,start_ticks,start_epoch,"
                 "utime,stime,nthreads,vol_ctxt,nonvol_ctxt,wchan,rchar,wchar,"
                 "syscr,syscw,read_bytes,write_bytes,exe,cmd0,timerfd_ms,"
                 "syscall_nr,sleep_req_ms\n");

    struct sigaction sa = { .sa_handler = on_signal };
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    g_self = getpid();
    read_boot_time();

    double t0 = mono_s(), next = t0;
    long samples = 0, rows = 0;
    while (!g_stop) {
        double ts = now_epoch();
        DIR *d = opendir("/proc");
        if (d) {
            struct dirent *e;
            while ((e = readdir(d)) != NULL) {
                if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
                pid_t pid = (pid_t)atoi(e->d_name);
                if (pid == g_self) continue;           /* do not observe ourselves */
                rows += sample_process(out, ts, label, pid);
            }
            closedir(d);
        }
        fflush(out);
        samples++;

        if (total > 0 && mono_s() - t0 >= total) break;
        next += interval;                               /* absolute schedule: no drift */
        struct timespec at = { .tv_sec = (time_t)next,
                               .tv_nsec = (long)((next - (time_t)next) * 1e9) };
        while (!g_stop && clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &at, NULL) == EINTR)
            ;
    }
    fclose(out);

    /* ---- overhead summary for the evaluation (CPU % and memory) ---- */
    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    double cpu_s = ru.ru_utime.tv_sec + ru.ru_utime.tv_usec / 1e6 +
                   ru.ru_stime.tv_sec + ru.ru_stime.tv_usec / 1e6;
    double wall = mono_s() - t0;
    char opath[512];
    snprintf(opath, sizeof opath, "%s.overhead", out_path);
    FILE *of = fopen(opath, "w");
    if (of) {
        fprintf(of, "observer,cpu_s,wall_s,cpu_pct,maxrss_mb,samples,rows\n");
        fprintf(of, "%s,%.3f,%.3f,%.3f,%.2f,%ld,%ld\n", label, cpu_s, wall,
                wall > 0 ? 100.0 * cpu_s / wall : 0.0, ru.ru_maxrss / 1024.0,
                samples, rows);
        fclose(of);
    }
    return 0;
}
