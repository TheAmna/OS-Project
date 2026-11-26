/* tree_rules.h 
 * obs: 0 = other user, 1 = same user, 2 = root
 * f[] feature order: 0=age_s, 1=asleep_s, 2=cpu_ticks, 3=io_bytes, 4=syscalls, 5=vol_ctxt, 6=nonvol_ctxt, 7=nthreads, 8=timer_wait, 9=timerfd_ms, 10=sleep_req_ms, 11=origin, 12=ppid1
 */
#ifndef TREE_RULES_H
#define TREE_RULES_H
#define TREE_NFEAT 13

static int tree_other(const double *f)
{
    if (f[11] <= 0.5000) { /* origin */
        return 0;
    } else {
        return 1;
    }
}

static int tree_same(const double *f)
{
    if (f[11] <= 0.5000) { /* origin */
        if (f[0] <= 0.0895) { /* age_s */
            return 0;
        } else {
            return 0;
        }
    } else {
        return 1;
    }
}

static int tree_root(const double *f)
{
    if (f[11] <= 0.5000) { /* origin */
        if (f[3] <= 92.5000) { /* io_bytes */
            return 0;
        } else {
            return 0;
        }
    } else {
        if (f[8] <= 0.5000) { /* timer_wait */
            return 1;
        } else {
            return 1;
        }
    }
}

static int tree_predict(int obs, const double *f)
{
    switch (obs) {
    case 0: return tree_other(f);
    case 1: return tree_same(f);
    default: return tree_root(f);
    }
}

#endif
