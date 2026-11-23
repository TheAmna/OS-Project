/* futex_sleeper.c - sleeps in FUTEX_WAIT with a timeout (nobody wakes it). */
#include "common.h"
#include <linux/futex.h>
#include <stdint.h>
#include <sys/syscall.h>

int main(int argc, char **argv)
{
    cfg_t c;
    parse_args(argc, argv, &c);

    double start = now_epoch();
    double cpu0 = cpu_ms_used();
    fprintf(stderr, "[futex] run=%s pid=%d sleeping %lds\n",
            c.run_id, (int)getpid(), c.duration_s);

    uint32_t word = 0;
    double deadline = mono_s() + (double)c.duration_s;
    for (;;) {
        double left = deadline - mono_s();
        if (left <= 0) break;
        struct timespec to = { .tv_sec = (time_t)left,
                               .tv_nsec = (long)((left - (time_t)left) * 1e9) };
        /* relative timeout, measured on CLOCK_MONOTONIC */
        long r = syscall(SYS_futex, &word, FUTEX_WAIT_PRIVATE, 0, &to, NULL, 0);
        if (r == -1 && errno == ETIMEDOUT) break;
        /* EINTR / EAGAIN: recompute the remaining time and wait again */
    }

    double wake = now_epoch();
    double cpu_pre = cpu_ms_used() - cpu0;
    burn_cpu_ms(c.burn_ms);
    log_ground_truth(&c, "futex", "plain", "", start, wake, now_epoch(),
                     1, cpu_pre);
    return 0;
}
