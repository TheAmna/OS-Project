/*
 * common.h - helpers shared by all test sleepers (sleepers/ and evasion/).
 *
 * The "fake malware" in this project is HARMLESS: it sleeps for a chosen time,
 * burns CPU for a bounded number of milliseconds, writes one row to the
 * ground-truth CSV and exits. No network, no file changes except the CSV.
 */
#ifndef SLEEPMON_COMMON_H
#define SLEEPMON_COMMON_H

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define GT_HEADER \
    "run_id,method,variant,duration_s,rep,pid,start_epoch,wake_epoch," \
    "burn_end_epoch,wakeups,cpu_ms_pre_wake,param\n"

typedef struct {
    long duration_s;      /* -d  total sleep length in seconds            */
    long burn_ms;         /* -b  bounded CPU burn after waking (ms)        */
    int  rep;             /* -n  repetition number (for the CSV)           */
    char run_id[64];      /* -r  unique id of this run                     */
    char gt_file[256];    /* -g  ground-truth CSV (appended to)            */
    char trigger[256];    /* -t  trigger file (trigger_file_sleeper only)  */
    char extra[64];       /* -P  extra text appended to the param column   */
    long chunk_ms;        /* -c  chunk length (evasion/chunked_sleep)      */
    long work_us;         /* -k  micro CPU work per chunk (us)             */
    long interval_ms;     /* -i  wake interval (decoy_io, mimic_daemon)    */
    long io_bytes;        /* -s  decoy I/O bytes per wake (decoy_io)       */
} cfg_t;

static inline double now_epoch(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (double)ts.tv_sec + ts.tv_nsec / 1e9;
}

static inline double mono_s(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + ts.tv_nsec / 1e9;
}

/* CPU time (user+system) used so far by this process, in milliseconds. */
static inline double cpu_ms_used(void)
{
    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    return ru.ru_utime.tv_sec * 1000.0 + ru.ru_utime.tv_usec / 1000.0 +
           ru.ru_stime.tv_sec * 1000.0 + ru.ru_stime.tv_usec / 1000.0;
}

/* Bounded CPU burn: spin for `us` microseconds of wall time, then return. */
static inline void burn_cpu_us(long us)
{
    double end = mono_s() + us / 1e6;
    volatile unsigned long x = 1;
    do {
        for (int i = 0; i < 2000; i++)
            x = x * 1664525UL + 1013904223UL;
    } while (mono_s() < end);
}
static inline void burn_cpu_ms(long ms) { burn_cpu_us(ms * 1000); }

static inline void cfg_defaults(cfg_t *c)
{
    memset(c, 0, sizeof *c);
    c->duration_s = 30;
    c->burn_ms = 2000;
    c->rep = 1;
    strcpy(c->run_id, "manual");
    strcpy(c->gt_file, "ground_truth.csv");
    c->chunk_ms = 500;
    c->work_us = 300;
    c->interval_ms = 1000;
    c->io_bytes = 4096;
}

static inline void usage(const char *prog)
{
    fprintf(stderr,
        "usage: %s [-d seconds] [-r run_id] [-n rep] [-g ground_truth.csv]\n"
        "          [-b burn_ms] [-t trigger_file] [-P extra] [-c chunk_ms]\n"
        "          [-k work_us] [-i interval_ms] [-s io_bytes]\n", prog);
}

static inline void parse_args(int argc, char **argv, cfg_t *c)
{
    int o;
    cfg_defaults(c);
    while ((o = getopt(argc, argv, "d:r:n:g:b:t:P:c:k:i:s:h")) != -1) {
        switch (o) {
        case 'd': c->duration_s = atol(optarg); break;
        case 'r': snprintf(c->run_id, sizeof c->run_id, "%s", optarg); break;
        case 'n': c->rep = atoi(optarg); break;
        case 'g': snprintf(c->gt_file, sizeof c->gt_file, "%s", optarg); break;
        case 'b': c->burn_ms = atol(optarg); break;
        case 't': snprintf(c->trigger, sizeof c->trigger, "%s", optarg); break;
        case 'P': snprintf(c->extra, sizeof c->extra, "%s", optarg); break;
        case 'c': c->chunk_ms = atol(optarg); break;
        case 'k': c->work_us = atol(optarg); break;
        case 'i': c->interval_ms = atol(optarg); break;
        case 's': c->io_bytes = atol(optarg); break;
        default: usage(argv[0]); exit(2);
        }
    }
    if (c->duration_s <= 0 || c->burn_ms < 0) {
        usage(argv[0]);
        exit(2);
    }
}

/*
 * Append one ground-truth row. A single write() on an O_APPEND descriptor is
 * atomic enough that several sleepers can log to the same file at once.
 */
static inline void log_ground_truth(const cfg_t *c, const char *method,
                                    const char *variant, const char *param,
                                    double start, double wake, double burn_end,
                                    long wakeups, double cpu_ms_pre_wake)
{
    int fd = open(c->gt_file, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0644);
    if (fd < 0) {
        perror("open ground-truth file");
        return;
    }
    struct stat st;
    if (fstat(fd, &st) == 0 && st.st_size == 0)
        if (write(fd, GT_HEADER, strlen(GT_HEADER)) < 0)
            perror("write header");

    char line[640];
    int n = snprintf(line, sizeof line,
        "%s,%s,%s,%ld,%d,%d,%.6f,%.6f,%.6f,%ld,%.2f,%s%s%s\n",
        c->run_id, method, variant, c->duration_s, c->rep, (int)getpid(),
        start, wake, burn_end, wakeups, cpu_ms_pre_wake, param,
        (c->extra[0] && param[0]) ? ";" : "", c->extra);
    if (n > 0 && write(fd, line, (size_t)n) < 0)
        perror("write ground truth");
    close(fd);
}

#endif /* SLEEPMON_COMMON_H */
