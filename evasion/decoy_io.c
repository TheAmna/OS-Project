/*
 * decoy_io.c - EVASION TRICK 2: fake activity. Every interval the program
 * does small reads/writes (to /dev/zero and /dev/null) so that its I/O
 * counters in /proc/PID/io keep growing like a normal program's.
 * Ground-truth: method=decoy_io, variant=evasive, param=interval_ms=..;io_bytes=..
 */
#include "../sleepers/common.h"
#include <poll.h>

int main(int argc, char **argv)
{
    cfg_t c;
    parse_args(argc, argv, &c);
    if (c.interval_ms <= 0) c.interval_ms = 1000;
    if (c.io_bytes <= 0 || c.io_bytes > 65536) c.io_bytes = 4096;

    double start = now_epoch();
    double cpu0 = cpu_ms_used();
    fprintf(stderr, "[decoy_io] run=%s pid=%d %lds, %ld bytes every %ldms\n",
            c.run_id, (int)getpid(), c.duration_s, c.io_bytes, c.interval_ms);

    int zero = open("/dev/zero", O_RDONLY);
    int null = open("/dev/null", O_WRONLY);
    char *buf = calloc(1, (size_t)c.io_bytes);

    double deadline = mono_s() + (double)c.duration_s;
    long wakeups = 0;
    for (;;) {
        double left = deadline - mono_s();
        if (left <= 0) break;
        long ms = (long)(left * 1000.0) + 1;
        if (ms > c.interval_ms) ms = c.interval_ms;
        poll(NULL, 0, (int)ms);
        wakeups++;
        if (mono_s() < deadline) {
            if (zero >= 0 && read(zero, buf, (size_t)c.io_bytes) < 0) { }
            if (null >= 0 && write(null, buf, (size_t)c.io_bytes) < 0) { }
        }
    }

    double wake = now_epoch();
    double cpu_pre = cpu_ms_used() - cpu0;
    burn_cpu_ms(c.burn_ms);

    char param[96];
    snprintf(param, sizeof param, "interval_ms=%ld;io_bytes=%ld", c.interval_ms, c.io_bytes);
    log_ground_truth(&c, "decoy_io", "evasive", param, start, wake, now_epoch(),
                     wakeups, cpu_pre);
    free(buf);
    return 0;
}
