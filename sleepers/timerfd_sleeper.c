/*
 * timerfd_sleeper.c - waits on a timerfd with epoll_wait(), then read()s it.
 * The kernel exposes the remaining time of a timerfd in /proc/PID/fdinfo.
 */
#include "common.h"
#include <stdint.h>
#include <sys/epoll.h>
#include <sys/timerfd.h>

int main(int argc, char **argv)
{
    cfg_t c;
    parse_args(argc, argv, &c);

    double start = now_epoch();
    double cpu0 = cpu_ms_used();
    fprintf(stderr, "[timerfd] run=%s pid=%d sleeping %lds\n",
            c.run_id, (int)getpid(), c.duration_s);

    int tfd = timerfd_create(CLOCK_MONOTONIC, 0);
    if (tfd < 0) { perror("timerfd_create"); return 1; }
    struct itimerspec its = { .it_value = { .tv_sec = c.duration_s } };
    if (timerfd_settime(tfd, 0, &its, NULL) < 0) { perror("timerfd_settime"); return 1; }

    int ep = epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event ev = { .events = EPOLLIN, .data.fd = tfd };
    if (ep < 0 || epoll_ctl(ep, EPOLL_CTL_ADD, tfd, &ev) < 0) {
        perror("epoll"); return 1;
    }

    struct epoll_event out;
    while (epoll_wait(ep, &out, 1, -1) < 0 && errno == EINTR)
        ;
    uint64_t expirations = 0;
    if (read(tfd, &expirations, sizeof expirations) < 0) perror("read timerfd");

    double wake = now_epoch();
    double cpu_pre = cpu_ms_used() - cpu0;
    burn_cpu_ms(c.burn_ms);
    log_ground_truth(&c, "timerfd", "plain", "", start, wake, now_epoch(),
                     1, cpu_pre);
    return 0;
}
