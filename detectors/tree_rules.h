/*
 * tree_rules.h - the decision-tree detector, hard-coded as C if/else rules.
 *
 * THIS FILE IS OVERWRITTEN by `python3 detectors/train_tree.py`. The version
 * checked in here is a hand-written starting tree so that detectors.c always
 * compiles, even before any training data exists.
 *
 * obs: 0 = other user, 1 = same user, 2 = root
 * f[] feature order (must match FEAT_NAMES in detectors.c):
 *   0 age_s        1 asleep_s   2 cpu_ticks   3 io_bytes    4 syscalls
 *   5 vol_ctxt     6 nonvol_ctxt 7 nthreads   8 timer_wait  9 timerfd_ms
 *  10 sleep_req_ms 11 origin    12 ppid1
 */
#ifndef TREE_RULES_H
#define TREE_RULES_H
#define TREE_NFEAT 13

static int tree_predict(int obs, const double *f)
{
    (void)obs;
    /* sleeping process from a suspicious place that has used almost no CPU */
    if (f[11] > 0.5 && f[2] <= 5.0)
        return 1;
    return 0;
}

#endif
