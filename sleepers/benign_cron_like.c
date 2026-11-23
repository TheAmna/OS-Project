/*
 * benign_cron_like.c - a NORMAL program that behaves like a cron job:
 * sleep for a period, run a short job, repeat until the runtime is over.
 * Used to measure false positives (never logged as malware).
 */
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static double mono_s(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

int main(int argc, char **argv)
{
    long period_s = 20, runtime_s = 3600, burn_ms = 200;
    int o;
    while ((o = getopt(argc, argv, "p:w:b:h")) != -1) {
        switch (o) {
        case 'p': period_s = atol(optarg); break;
        case 'w': runtime_s = atol(optarg); break;
        case 'b': burn_ms = atol(optarg); break;
        default:
            fprintf(stderr, "usage: %s [-p period_s] [-w runtime_s] [-b job_ms]\n", argv[0]);
            return 2;
        }
    }
    double end = mono_s() + runtime_s;
    while (mono_s() < end) {
        struct timespec req = { .tv_sec = period_s }, rem;
        while (nanosleep(&req, &rem) == -1 && errno == EINTR)
            req = rem;
        /* the "job": read a little, compute a little, write a little */
        char buf[256];
        int fd = open("/proc/loadavg", O_RDONLY);
        if (fd >= 0) { if (read(fd, buf, sizeof buf) < 0) { } close(fd); }
        double t_end = mono_s() + burn_ms / 1000.0;
        volatile unsigned long x = 1;
        while (mono_s() < t_end)
            for (int i = 0; i < 2000; i++) x = x * 1664525UL + 1013904223UL;
        fd = open("/dev/null", O_WRONLY);
        if (fd >= 0) { if (write(fd, "job done\n", 9) < 0) { } close(fd); }
    }
    return 0;
}
