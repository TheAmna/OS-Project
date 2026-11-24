/*
 * detectors.c - turns the monitor's CSV into alerts (three detectors).
 *
 *   (a) naive_X       : alert when a process has been asleep > X seconds
 *   (b) born_dormant  : weighted score of three signals (see README)
 *   (c) tree          : decision tree trained offline (tree_rules.h)
 *
 * The program replays a monitor CSV row by row, in time order, exactly as a
 * live monitor would see it, and writes one alert per (process, detector) the
 * first time that detector fires. The alert timestamp is the sample time.
 *
 * Build: gcc -O2 -o bin/detectors detectors/detectors.c
 * Run:   bin/detectors -i data/main/monitor_root.csv -o data/main/alerts_root.csv \
 *                      [-f features.csv] [-n 5,10,20,30,60] [-m 3] [-c 5] [-s 16384] [-w 2.5]
 *
 * "asleep" = the process is in state S AND its CPU ticks have not changed
 * since asleep_s started counting (so a process that wakes briefly and uses
 * CPU starts counting from zero again).
 */
#define _GNU_SOURCE
#include <getopt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tree_rules.h"

enum { F_AGE, F_ASLEEP, F_CPU, F_IO, F_SYSCALLS, F_VOL, F_NONVOL, F_NTHREADS,
       F_TIMER, F_TIMERFD, F_REQ, F_ORIGIN, F_PPID1, NFEAT };
static const char *FEAT_NAMES[NFEAT] = {
    "age_s", "asleep_s", "cpu_ticks", "io_bytes", "syscalls", "vol_ctxt",
    "nonvol_ctxt", "nthreads", "timer_wait", "timerfd_ms", "sleep_req_ms",
    "origin", "ppid1" };
_Static_assert(TREE_NFEAT == NFEAT, "tree_rules.h was generated for a different feature list");

#define MAX_FIELDS 32
#define MAX_NAIVE 8
#define TABLE_BITS 17
#define TABLE_SIZE (1u << TABLE_BITS)

typedef struct {
    double ts, start_epoch;
    char observer[16], comm[64], wchan[64], exe[256], cmd0[256], state;
    long pid, ppid, uid, nthreads, vol, nonvol;
    unsigned long long start_ticks;
    long utime, stime, rchar, wchar, syscr, syscw, rbytes, wbytes;
    long tfd_ms, sys_nr, req_ms;
} row_t;

typedef struct {
    int used;
    long pid;
    unsigned long long start_ticks;
    double first_ts, idle_since;
    long last_cpu;
    uint32_t alerted;
} proc_t;

static proc_t *g_table;

static proc_t *lookup(long pid, unsigned long long st, int *is_new)
{
    uint32_t h = ((uint32_t)pid * 2654435761u) ^ (uint32_t)st;
    for (uint32_t n = 0; n < TABLE_SIZE; n++) {
        proc_t *p = &g_table[(h + n) & (TABLE_SIZE - 1)];
        if (!p->used) {
            p->used = 1; p->pid = pid; p->start_ticks = st;
            *is_new = 1;
            return p;
        }
        if (p->pid == pid && p->start_ticks == st) { *is_new = 0; return p; }
    }
    fprintf(stderr, "process table full\n");
    exit(1);
}

static int split(char *line, char **f)
{
    int n = 0;
    char *p = line;
    f[n++] = p;
    while (*p && n < MAX_FIELDS) {
        if (*p == ',' ) { *p = '\0'; f[n++] = p + 1; }
        else if (*p == '\n' || *p == '\r') { *p = '\0'; break; }
        p++;
    }
    return n;
}

static int parse_row(char *line, row_t *r)
{
    char *f[MAX_FIELDS];
    if (split(line, f) < 26) return 0;
    r->ts = atof(f[0]);
    snprintf(r->observer, sizeof r->observer, "%s", f[1]);
    r->pid = atol(f[2]);  r->ppid = atol(f[3]);  r->uid = atol(f[4]);
    snprintf(r->comm, sizeof r->comm, "%s", f[5]);
    r->state = f[6][0];
    r->start_ticks = strtoull(f[7], NULL, 10);
    r->start_epoch = atof(f[8]);
    r->utime = atol(f[9]); r->stime = atol(f[10]);
    r->nthreads = atol(f[11]); r->vol = atol(f[12]); r->nonvol = atol(f[13]);
    snprintf(r->wchan, sizeof r->wchan, "%s", f[14]);
    r->rchar = atol(f[15]); r->wchar = atol(f[16]);
    r->syscr = atol(f[17]); r->syscw = atol(f[18]);
    r->rbytes = atol(f[19]); r->wbytes = atol(f[20]);
    snprintf(r->exe, sizeof r->exe, "%s", f[21]);
    snprintf(r->cmd0, sizeof r->cmd0, "%s", f[22]);
    r->tfd_ms = atol(f[23]); r->sys_nr = atol(f[24]); r->req_ms = atol(f[25]);
    return 1;
}

static int starts_with(const char *s, const char *p) { return strncmp(s, p, strlen(p)) == 0; }

/* ---- signal 2: is the process waiting in a timer / timeout-capable call? ---- */
static int is_sleep_syscall(long nr)
{
    return
#ifdef SYS_nanosleep
        nr == 35 ||
#endif
        nr == 230 /*clock_nanosleep*/ || nr == 7 /*poll*/ || nr == 271 /*ppoll*/ ||
        nr == 232 /*epoll_wait*/ || nr == 281 /*epoll_pwait*/ || nr == 441 /*epoll_pwait2*/ ||
        nr == 202 /*futex*/ || nr == 23 /*select*/ || nr == 270 /*pselect6*/;
}

static int wchan_is_timer(const char *w)
{
    static const char *keys[] = { "nanosleep", "hrtimer", "futex", "poll",
                                  "timerfd", "schedule_timeout", "select", NULL };
    for (int i = 0; keys[i]; i++)
        if (strstr(w, keys[i])) return 1;
    return 0;
}

/* 1 = timer-type wait seen, 0 = something readable but not a timer wait, -1 = nothing readable */
static int timer_wait(const row_t *r)
{
    int known = 0;
    if (r->tfd_ms >= 0 || r->req_ms >= 0) return 1;
    if (r->sys_nr >= 0) { if (is_sleep_syscall(r->sys_nr)) return 1; known = 1; }
    if (strcmp(r->wchan, "-") != 0 && strcmp(r->wchan, "0") != 0) {
        if (wchan_is_timer(r->wchan)) return 1;
        known = 1;
    }
    return known ? 0 : -1;
}

/* ---- signal 3: suspicious origin ---- */
static int origin_flag(const row_t *r)
{
    const char *path = strcmp(r->exe, "-") != 0 ? r->exe : r->cmd0;
    if (strcmp(path, "-") == 0) return 0;
    if (starts_with(path, "/tmp/") || starts_with(path, "/dev/shm/") ||
        starts_with(path, "/var/tmp/"))
        return 1;
    if (strstr(r->exe, "(deleted)")) return 1;
    if (r->ppid == 1 && (starts_with(path, "/home/") || starts_with(path, "/workspaces/")))
        return 1;
    return 0;
}

static int obs_index(const char *o)
{
    if (strcmp(o, "other") == 0) return 0;
    if (strcmp(o, "same") == 0) return 1;
    return 2;
}

int main(int argc, char **argv)
{
    const char *in_path = NULL, *out_path = NULL, *feat_path = NULL;
    double naive_x[MAX_NAIVE] = { 5, 10, 20, 30, 60 };
    int n_naive = 5;
    double min_dormant = 3, cpu_max = 5, io_max = 16384, score_thr = 2.5;
    int o;
    while ((o = getopt(argc, argv, "i:o:f:n:m:c:s:w:h")) != -1) {
        switch (o) {
        case 'i': in_path = optarg; break;
        case 'o': out_path = optarg; break;
        case 'f': feat_path = optarg; break;
        case 'n': {
            n_naive = 0;
            char *copy = strdup(optarg), *save = NULL;
            for (char *t = strtok_r(copy, ",", &save); t && n_naive < MAX_NAIVE;
                 t = strtok_r(NULL, ",", &save))
                naive_x[n_naive++] = atof(t);
            free(copy);
            break;
        }
        case 'm': min_dormant = atof(optarg); break;
        case 'c': cpu_max = atof(optarg); break;
        case 's': io_max = atof(optarg); break;
        case 'w': score_thr = atof(optarg); break;
        default:
            fprintf(stderr, "usage: %s -i monitor.csv -o alerts.csv [-f features.csv] "
                            "[-n 5,10,20] [-m min_dormant_s] [-c cpu_max_ticks] "
                            "[-s io_max_bytes] [-w score_threshold]\n", argv[0]);
            return 2;
        }
    }
    if (!in_path || !out_path) {
        fprintf(stderr, "need -i and -o (see -h)\n");
        return 2;
    }
    FILE *in = fopen(in_path, "r");
    FILE *out = fopen(out_path, "w");
    FILE *ff = feat_path ? fopen(feat_path, "w") : NULL;
    if (!in || !out || (feat_path && !ff)) { perror("fopen"); return 1; }

    fprintf(out, "alert_ts,observer,detector,pid,start_ticks,comm,exe,asleep_s,detail\n");
    if (ff) {
        fprintf(ff, "ts,observer,pid,start_ticks,comm");
        for (int i = 0; i < NFEAT; i++) fprintf(ff, ",%s", FEAT_NAMES[i]);
        fprintf(ff, "\n");
    }

    g_table = calloc(TABLE_SIZE, sizeof(proc_t));
    static char line[4096];
    if (!fgets(line, sizeof line, in)) return 0;            /* skip header */

    while (fgets(line, sizeof line, in)) {
        row_t r;
        if (!parse_row(line, &r)) continue;
        int is_new;
        proc_t *p = lookup(r.pid, r.start_ticks, &is_new);
        long cpu = r.utime + r.stime;

        /* ---- how long has it been asleep (state S, CPU ticks unchanged)? ---- */
        if (is_new) {
            p->first_ts = r.ts;
            p->idle_since = (r.state == 'S') ? r.ts : -1;
        } else if (r.state != 'S') {
            p->idle_since = -1;
        } else if (cpu != p->last_cpu || p->idle_since < 0) {
            p->idle_since = r.ts;                           /* new idle period */
        }
        p->last_cpu = cpu;
        double asleep_s = (r.state == 'S' && p->idle_since >= 0) ? r.ts - p->idle_since : 0;

        /* ---- features ---- */
        double f[NFEAT];
        f[F_AGE] = r.ts - r.start_epoch;
        f[F_ASLEEP] = asleep_s;
        f[F_CPU] = (double)cpu;
        f[F_IO] = r.rchar < 0 ? -1 : (double)(r.rchar + r.wchar);
        f[F_SYSCALLS] = r.syscr < 0 ? -1 : (double)(r.syscr + r.syscw);
        f[F_VOL] = (double)r.vol;
        f[F_NONVOL] = (double)r.nonvol;
        f[F_NTHREADS] = (double)r.nthreads;
        f[F_TIMER] = timer_wait(&r);
        f[F_TIMERFD] = (double)r.tfd_ms;
        f[F_REQ] = (double)r.req_ms;
        f[F_ORIGIN] = origin_flag(&r);
        f[F_PPID1] = r.ppid == 1;

        if (ff && r.state == 'S') {
            fprintf(ff, "%.3f,%s,%ld,%llu,%s", r.ts, r.observer, r.pid, r.start_ticks, r.comm);
            for (int i = 0; i < NFEAT; i++) fprintf(ff, ",%.3f", f[i]);
            fprintf(ff, "\n");
        }
        if (r.state != 'S') continue;                       /* detectors look at sleepers */

        /* ---- (a) naive rule, several thresholds ---- */
        for (int i = 0; i < n_naive; i++) {
            if (!(p->alerted & (1u << i)) && asleep_s >= naive_x[i]) {
                p->alerted |= 1u << i;
                fprintf(out, "%.3f,%s,naive_%g,%ld,%llu,%s,%s,%.1f,\n", r.ts, r.observer,
                        naive_x[i], r.pid, r.start_ticks, r.comm, r.exe, asleep_s);
            }
        }

        /* ---- (b) born-dormant score ---- */
        if (!(p->alerted & (1u << 8))) {
            int dormant = asleep_s >= min_dormant && f[F_CPU] <= cpu_max &&
                          (f[F_IO] < 0 || f[F_IO] <= io_max);
            double score = 1.0 * dormant + 1.0 * (f[F_TIMER] > 0.5) + 1.5 * f[F_ORIGIN];
            if (score >= score_thr) {
                p->alerted |= 1u << 8;
                fprintf(out, "%.3f,%s,born_dormant,%ld,%llu,%s,%s,%.1f,score=%.2f\n", r.ts,
                        r.observer, r.pid, r.start_ticks, r.comm, r.exe, asleep_s, score);
            }
        }

        /* ---- (c) decision tree ---- */
        if (!(p->alerted & (1u << 9)) && tree_predict(obs_index(r.observer), f)) {
            p->alerted |= 1u << 9;
            fprintf(out, "%.3f,%s,tree,%ld,%llu,%s,%s,%.1f,\n", r.ts, r.observer, r.pid,
                    r.start_ticks, r.comm, r.exe, asleep_s);
        }
    }
    fclose(in);
    fclose(out);
    if (ff) fclose(ff);
    free(g_table);
    return 0;
}
