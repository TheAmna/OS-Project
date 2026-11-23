/*
 * mimic_daemon.c - EVASION TRICK 3: behave like a normal polling daemon.
 * Wakes every interval, reads /proc/self/stat, writes a few bytes, and goes
 * back to poll(), exactly like sleepers/benign_polling_loop.c, until the
 * hidden wake time arrives.
 * Ground-truth: method=mimic, variant=evasive, param=interval_ms=..
 */
#include "../sleepers/common.h"
#include <poll.h>

int main(int argc, char **argv)
{
    cfg_t c;
    parse_args(argc, argv, &c);
    if (c.interval_ms <= 0) c.interval_ms = 1000;

    double start = now_epoch();
    double cpu0 = cpu_ms_used();
    fprintf(stderr, "[mimic] run=%s pid=%d %lds, polling every %ldms\n",
            c.run_id, (int)getpid(), c.duration_s, c.interval_ms);

    int null = open("/dev/null", O_WRONLY);
    double deadline = mono_s() + (double)c.duration_s;
    long wakeups = 0;
    unsigned long counter = 0;
    for (;;) {
        double left = deadline - mono_s();
        if (left <= 0) break;
        long ms = (long)(left * 1000.0) + 1;
        if (ms > c.interval_ms) ms = c.interval_ms;
        poll(NULL, 0, (int)ms);
        wakeups++;
        if (mono_s() < deadline) {
            char buf[512], msg[32];
            int fd = open("/proc/self/stat", O_RDONLY);
            if (fd >= 0) { if (read(fd, buf, sizeof buf) < 0) { } close(fd); }
            int n = snprintf(msg, sizeof msg, "tick %lu\n", ++counter);
            if (null >= 0 && write(null, msg, (size_t)n) < 0) { }
        }
    }

    double wake = now_epoch();
    double cpu_pre = cpu_ms_used() - cpu0;
    burn_cpu_ms(c.burn_ms);

    char param[64];
    snprintf(param, sizeof param, "interval_ms=%ld", c.interval_ms);
    log_ground_truth(&c, "mimic", "evasive", param, start, wake, now_epoch(),
                     wakeups, cpu_pre);
    return 0;
}
