/*
 * trigger_file_sleeper.c - CONTROL CASE: no timer at all.
 * Blocks in read() on an inotify descriptor until the file given with -t
 * appears. run_experiments.sh creates that file after `duration` seconds.
 */
#include "common.h"
#include <libgen.h>
#include <sys/inotify.h>

int main(int argc, char **argv)
{
    cfg_t c;
    parse_args(argc, argv, &c);
    if (!c.trigger[0]) {
        fprintf(stderr, "trigger_file_sleeper needs -t <trigger_file>\n");
        return 2;
    }

    double start = now_epoch();
    double cpu0 = cpu_ms_used();
    fprintf(stderr, "[trigger_file] run=%s pid=%d waiting for %s\n",
            c.run_id, (int)getpid(), c.trigger);

    char dirbuf[512];
    snprintf(dirbuf, sizeof dirbuf, "%s", c.trigger);
    char *dir = dirname(dirbuf);

    int in = inotify_init1(IN_CLOEXEC);
    if (in < 0 || inotify_add_watch(in, dir,
            IN_CREATE | IN_MOVED_TO | IN_CLOSE_WRITE | IN_ATTRIB) < 0) {
        perror("inotify");
        return 1;
    }

    char buf[4096];
    /* check AFTER adding the watch so we cannot miss the file */
    while (access(c.trigger, F_OK) != 0) {
        ssize_t r = read(in, buf, sizeof buf);   /* blocks here */
        if (r < 0 && errno != EINTR) { perror("read inotify"); return 1; }
    }

    double wake = now_epoch();
    double cpu_pre = cpu_ms_used() - cpu0;
    burn_cpu_ms(c.burn_ms);
    log_ground_truth(&c, "trigger_file", "plain", "", start, wake, now_epoch(),
                     1, cpu_pre);
    return 0;
}
