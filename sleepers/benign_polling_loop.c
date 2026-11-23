/*
 * benign_polling_loop.c - a NORMAL daemon-like program: wakes every
 * `interval` ms, does a tiny amount of work (reads /proc/self/stat, writes a
 * few bytes), and goes back to poll(). Never logged as malware.
 */
#include <fcntl.h>
#include <getopt.h>
#include <poll.h>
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
    long interval_ms = 1000, runtime_s = 3600;
    int o;
    while ((o = getopt(argc, argv, "i:w:h")) != -1) {
        switch (o) {
        case 'i': interval_ms = atol(optarg); break;
        case 'w': runtime_s = atol(optarg); break;
        default:
            fprintf(stderr, "usage: %s [-i interval_ms] [-w runtime_s]\n", argv[0]);
            return 2;
        }
    }
    int null_fd = open("/dev/null", O_WRONLY);
    double end = mono_s() + runtime_s;
    unsigned long counter = 0;
    while (mono_s() < end) {
        poll(NULL, 0, (int)interval_ms);
        char buf[512];
        int fd = open("/proc/self/stat", O_RDONLY);
        if (fd >= 0) { if (read(fd, buf, sizeof buf) < 0) { } close(fd); }
        char msg[32];
        int n = snprintf(msg, sizeof msg, "tick %lu\n", ++counter);
        if (null_fd >= 0 && write(null_fd, msg, (size_t)n) < 0) { }
    }
    return 0;
}
