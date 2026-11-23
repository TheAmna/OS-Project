/* poll_sleeper.c - sleeps in poll() with no file descriptors and a timeout. */
#include "common.h"
#include <poll.h>

int main(int argc, char **argv)
{
    cfg_t c;
    parse_args(argc, argv, &c);

    double start = now_epoch();
    double cpu0 = cpu_ms_used();
    fprintf(stderr, "[poll] run=%s pid=%d sleeping %lds\n",
            c.run_id, (int)getpid(), c.duration_s);

    double deadline = mono_s() + (double)c.duration_s;
    for (;;) {
        double left = deadline - mono_s();
        if (left <= 0) break;
        int ms = (int)(left * 1000.0) + 1;
        if (poll(NULL, 0, ms) == 0) break;   /* 0 = timeout expired */
    }

    double wake = now_epoch();
    double cpu_pre = cpu_ms_used() - cpu0;
    burn_cpu_ms(c.burn_ms);
    log_ground_truth(&c, "poll", "plain", "", start, wake, now_epoch(),
                     1, cpu_pre);
    return 0;
}
