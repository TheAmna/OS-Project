/*
 * chunked_sleep.c - EVASION TRICK 1: many short sleeps instead of one long one.
 * After every chunk the program does a tiny bit of CPU work (-k microseconds)
 * so that it never looks like one uninterrupted sleep.
 * Ground-truth: method=chunked, variant=evasive, param=chunk_ms=..;work_us=..
 */
#include "../sleepers/common.h"

int main(int argc, char **argv)
{
    cfg_t c;
    parse_args(argc, argv, &c);
    if (c.chunk_ms <= 0) c.chunk_ms = 500;

    double start = now_epoch();
    double cpu0 = cpu_ms_used();
    fprintf(stderr, "[chunked] run=%s pid=%d %lds in %ldms chunks\n",
            c.run_id, (int)getpid(), c.duration_s, c.chunk_ms);

    double deadline = mono_s() + (double)c.duration_s;
    long wakeups = 0;
    for (;;) {
        double left = deadline - mono_s();
        if (left <= 0) break;
        double want = c.chunk_ms / 1000.0;
        if (want > left) want = left;
        struct timespec req = { .tv_sec = (time_t)want,
                                .tv_nsec = (long)((want - (time_t)want) * 1e9) };
        nanosleep(&req, NULL);
        wakeups++;
        if (mono_s() < deadline) burn_cpu_us(c.work_us);   /* keep looking alive */
    }

    double wake = now_epoch();
    double cpu_pre = cpu_ms_used() - cpu0;
    burn_cpu_ms(c.burn_ms);

    char param[96];
    snprintf(param, sizeof param, "chunk_ms=%ld;work_us=%ld", c.chunk_ms, c.work_us);
    log_ground_truth(&c, "chunked", "evasive", param, start, wake, now_epoch(),
                     wakeups, cpu_pre);
    return 0;
}
