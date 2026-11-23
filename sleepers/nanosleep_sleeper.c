/* nanosleep_sleeper.c - sleeps with nanosleep(), then burns CPU briefly. */
#include "common.h"

int main(int argc, char **argv)
{
    cfg_t c;
    parse_args(argc, argv, &c);

    double start = now_epoch();
    double cpu0 = cpu_ms_used();
    fprintf(stderr, "[nanosleep] run=%s pid=%d sleeping %lds\n",
            c.run_id, (int)getpid(), c.duration_s);

    struct timespec req = { .tv_sec = c.duration_s, .tv_nsec = 0 }, rem;
    while (nanosleep(&req, &rem) == -1 && errno == EINTR)
        req = rem;                       /* resume after a signal */

    double wake = now_epoch();           /* ground-truth wake time */
    double cpu_pre = cpu_ms_used() - cpu0;
    burn_cpu_ms(c.burn_ms);
    log_ground_truth(&c, "nanosleep", "plain", "", start, wake, now_epoch(),
                     1, cpu_pre);
    return 0;
}
