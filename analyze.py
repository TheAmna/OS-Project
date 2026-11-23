#!/usr/bin/env python3
"""
analyze.py - joins the alert logs with the ground-truth wake times and computes
every metric of the project. Writes CSV tables, a Markdown observability table
and PNG figures into results/.

Usage
  python3 analyze.py                                   # default directories
  python3 analyze.py --main data/main --benign data/benign data/benign_b \
                     --evasion data/evasion --out results

Metrics (as defined in the work plan)
  detected_before_wake : yes/no per run (first alert time <= wake time)
  lead_time_s          : wake time - first alert time, only when positive (+-1 s sampling error)
  false positives      : alerts on benign processes per hour and per 100 processes
  overhead             : monitor CPU % and memory (MB)
Statistics
  means with 95 % t-confidence intervals; Wilson 95 % intervals for detection rates;
  exact Poisson 95 % intervals for (small) false-positive counts.
"""
import argparse
import glob
import math
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from scipy import stats

OBSERVERS = ["other", "same", "root"]
BASE_DETECTORS = ["naive_5", "naive_10", "naive_20", "naive_30", "naive_60", "born_dormant", "tree"]
EXCLUDE_COMM = ("monitor", "sleepmon-monito")        # our own monitors are not "benign workload"


# ----------------------------------------------------------------- statistics
def wilson(k, n, z=1.96):
    if n == 0:
        return float("nan"), float("nan")
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return c - h, c + h


def mean_ci(values):
    x = np.asarray([v for v in values if not pd.isna(v)], dtype=float)
    n = len(x)
    if n == 0:
        return float("nan"), float("nan"), float("nan"), 0
    m = float(x.mean())
    if n < 2:
        return m, float("nan"), float("nan"), n
    h = stats.t.ppf(0.975, n - 1) * x.std(ddof=1) / math.sqrt(n)
    return m, m - h, m + h, n


def poisson_ci(k, alpha=0.05):
    lo = 0.0 if k == 0 else stats.chi2.ppf(alpha / 2, 2 * k) / 2
    hi = stats.chi2.ppf(1 - alpha / 2, 2 * (k + 1)) / 2
    return lo, hi


# --------------------------------------------------------------------- loading
def read_csv(path, **kw):
    return pd.read_csv(path, **kw) if os.path.exists(path) else None


def load_alerts(directory):
    out = {}
    for obs in OBSERVERS:
        a = read_csv(os.path.join(directory, f"alerts_{obs}.csv"))
        if a is not None:
            out[obs] = a
    return out


def parse_param(p):
    d = {}
    if isinstance(p, str):
        for part in p.split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                d[k] = v
    return d


def detector_names(*alert_dicts):
    names = set(BASE_DETECTORS)
    for ad in alert_dicts:
        for a in ad.values():
            names |= set(a["detector"].unique())
    def key(n):
        return (0, float(n.split("_")[1])) if n.startswith("naive_") else (1, n)
    return sorted(names, key=key)


# ------------------------------------------------------------------ detection
def detection_runs(gt, alerts, detectors):
    """One row per run x observer x detector."""
    rows = []
    for obs, a in alerts.items():
        for _, g in gt.iterrows():
            sub = a[(a["pid"] == g["pid"]) & (a["alert_ts"] >= g["start_epoch"] - 2) &
                    (a["alert_ts"] <= g["burn_end_epoch"] + 60)]
            for det in detectors:
                d = sub[sub["detector"] == det]
                first = float(d["alert_ts"].min()) if len(d) else float("nan")
                before = bool(len(d)) and first <= g["wake_epoch"]
                rows.append(dict(run_id=g["run_id"], method=g["method"], variant=g["variant"],
                                 duration_s=g["duration_s"], rep=g["rep"], param=g.get("param", ""),
                                 observer=obs, detector=det,
                                 detected_before_wake=int(before),
                                 first_alert_ts=first,
                                 lead_time_s=(g["wake_epoch"] - first) if before else float("nan")))
    return pd.DataFrame(rows)


def summarize(runs, by):
    rows = []
    for key, g in runs.groupby(by):
        n, k = len(g), int(g["detected_before_wake"].sum())
        lo, hi = wilson(k, n)
        m, mlo, mhi, nl = mean_ci(g["lead_time_s"])
        rec = dict(zip(by, key if isinstance(key, tuple) else (key,)))
        rec.update(n_runs=n, n_detected=k, detection_rate=round(k / n, 3),
                   rate_ci_low=round(lo, 3), rate_ci_high=round(hi, 3),
                   lead_mean_s=round(m, 2) if nl else float("nan"),
                   lead_ci_low=round(mlo, 2) if nl > 1 else float("nan"),
                   lead_ci_high=round(mhi, 2) if nl > 1 else float("nan"))
        rows.append(rec)
    return pd.DataFrame(rows)


# --------------------------------------------------------------- observability
FIELDS = [
    ("wchan", lambda d: ~d["wchan"].astype(str).isin(["-", "0"])),
    ("io", lambda d: d["rchar"] >= 0),
    ("ctxt", lambda d: d["vol_ctxt"] >= 0),
    ("exe", lambda d: d["exe"].astype(str) != "-"),
    ("timerfd", lambda d: d["timerfd_ms"] >= 0),
    ("syscall", lambda d: d["syscall_nr"] >= 0),
    ("sleep_len", lambda d: d["sleep_req_ms"] >= 0),
]


def observability(gt, main_dir, out_dir):
    plain = gt[gt["variant"] == "plain"]
    detail = []
    for obs in OBSERVERS:
        mon = read_csv(os.path.join(main_dir, f"monitor_{obs}.csv"))
        if mon is None:
            continue
        g_ = plain[["pid", "method", "start_epoch", "wake_epoch"]].rename(
            columns={"start_epoch": "gt_start", "wake_epoch": "gt_wake"})
        m = mon.merge(g_, on="pid")          # monitor also has its own start_epoch column
        m = m[(m["ts"] >= m["gt_start"] - 2) & (m["ts"] <= m["gt_wake"])]
        for method, g in m.groupby("method"):
            detail.append(dict(method=method, observer=obs, field="stat+status(basic)",
                               pct_rows=100.0, n_rows=len(g)))
            for name, fn in FIELDS:
                detail.append(dict(method=method, observer=obs, field=name,
                                   pct_rows=round(100.0 * fn(g).mean(), 1), n_rows=len(g)))
    det = pd.DataFrame(detail)
    if det.empty:
        return det
    det.to_csv(os.path.join(out_dir, "observability_detail.csv"), index=False)

    lines = ["| Sleep method | " + " | ".join(OBSERVERS) + " |",
             "|---|" + "---|" * len(OBSERVERS)]
    for method in sorted(det["method"].unique()):
        cells = []
        for obs in OBSERVERS:
            s = det[(det.method == method) & (det.observer == obs) & (det.field != "stat+status(basic)")]
            vis = [r.field for r in s.itertuples() if r.pct_rows >= 50]
            cells.append("stat" + ("".join(", " + v for v in vis) if vis else " only"))
        lines.append(f"| {method} | " + " | ".join(cells) + " |")
    lines += ["", "`stat` = state, CPU ticks, parent, start time (always readable). A field is listed "
              "when it was readable in at least 50 % of the pre-wake samples. `sleep_len` = the "
              "requested sleep length was recovered (syscall + /proc/PID/mem); `timerfd` = remaining "
              "timer time from fdinfo."]
    with open(os.path.join(out_dir, "observability_table.md"), "w") as fh:
        fh.write("\n".join(lines) + "\n")
    return det


# -------------------------------------------------------------- false positives
def false_positives(benign_dirs, detectors):
    rows = []
    totals = {}
    for d in benign_dirs:
        alerts = load_alerts(d)
        for obs in OBSERVERS:
            mon = read_csv(os.path.join(d, f"monitor_{obs}.csv"), usecols=["ts", "pid", "start_ticks", "comm"])
            if mon is None:
                continue
            mon = mon[~mon["comm"].astype(str).str.startswith(EXCLUDE_COMM)]
            hours = (mon["ts"].max() - mon["ts"].min()) / 3600.0
            nproc = mon.drop_duplicates(["pid", "start_ticks"]).shape[0]
            a = alerts.get(obs)
            for det in detectors:
                k = 0
                if a is not None:
                    s = a[(a["detector"] == det) & ~a["comm"].astype(str).str.startswith(EXCLUDE_COMM)]
                    k = len(s)
                t = totals.setdefault((obs, det), [0, 0.0, 0])
                t[0] += k; t[1] += hours; t[2] += nproc
                rows.append(row_fp(os.path.basename(os.path.normpath(d)), obs, det, k, hours, nproc))
    for (obs, det), (k, hours, nproc) in totals.items():
        rows.append(row_fp("ALL", obs, det, k, hours, nproc))
    return pd.DataFrame(rows)


def row_fp(source, obs, det, k, hours, nproc):
    lo, hi = poisson_ci(k)
    hours = max(hours, 1e-9)
    nproc = max(nproc, 1)
    return dict(source=source, observer=obs, detector=det, false_alerts=k,
                hours=round(hours, 3), processes=nproc,
                fp_per_hour=round(k / hours, 3), fp_per_hour_low=round(lo / hours, 3),
                fp_per_hour_high=round(hi / hours, 3),
                fp_per_100_proc=round(100 * k / nproc, 2),
                fp_per_100_proc_low=round(100 * lo / nproc, 2),
                fp_per_100_proc_high=round(100 * hi / nproc, 2))


# --------------------------------------------------------------------- overhead
def overhead(dirs):
    rows = []
    for d in dirs:
        for p in glob.glob(os.path.join(d, "monitor_*.csv.overhead")):
            o = pd.read_csv(p)
            o.insert(0, "source", os.path.basename(os.path.normpath(d)))
            rows.append(o)
    if not rows:
        return pd.DataFrame()
    df = pd.concat(rows, ignore_index=True)
    out = []
    for obs, g in df.groupby("observer"):
        c, clo, chi, _ = mean_ci(g["cpu_pct"])
        m, mlo, mhi, _ = mean_ci(g["maxrss_mb"])
        out.append(dict(observer=obs, n_runs=len(g), cpu_pct_mean=round(c, 3),
                        cpu_pct_ci_low=round(clo, 3), cpu_pct_ci_high=round(chi, 3),
                        maxrss_mb_mean=round(m, 2), maxrss_mb_ci_low=round(mlo, 2),
                        maxrss_mb_ci_high=round(mhi, 2)))
    return pd.DataFrame(out)


# ---------------------------------------------------------------------- figures
def fig_detection(summary, out_dir):
    s = summary[summary["variant"] == "plain"]
    if s.empty:
        return
    pooled = (s.groupby(["method", "observer", "detector"])[["n_runs", "n_detected"]].sum().reset_index())
    pooled["rate"] = pooled["n_detected"] / pooled["n_runs"]
    dets = list(pooled["detector"].unique())
    methods = sorted(pooled["method"].unique())
    obs_list = [o for o in OBSERVERS if o in set(pooled["observer"])]
    fig, axes = plt.subplots(1, len(obs_list), figsize=(5.2 * len(obs_list), 4), sharey=True, squeeze=False)
    w = 0.8 / max(len(dets), 1)
    for ax, obs in zip(axes[0], obs_list):
        for i, det in enumerate(dets):
            v = [pooled[(pooled.method == m) & (pooled.observer == obs) & (pooled.detector == det)]["rate"].mean()
                 for m in methods]
            ax.bar(np.arange(len(methods)) + i * w, v, w, label=det)
        ax.set_xticks(np.arange(len(methods)) + 0.4 - w / 2)
        ax.set_xticklabels(methods, rotation=30, ha="right")
        ax.set_title(f"observer: {obs}")
        ax.set_ylim(0, 1.05)
    axes[0][0].set_ylabel("detected before wake (fraction of runs)")
    axes[0][-1].legend(fontsize=7, ncol=2)
    fig.tight_layout()
    fig.savefig(os.path.join(out_dir, "fig_detection_rate.png"), dpi=150)
    plt.close(fig)


def fig_lead(summary, out_dir):
    s = summary[(summary["variant"] == "plain") & summary["lead_mean_s"].notna()]
    if s.empty:
        return
    for dur in sorted(s["duration_s"].unique()):
        sd = s[s["duration_s"] == dur]
        obs_list = [o for o in OBSERVERS if o in set(sd["observer"])]
        dets = list(sd["detector"].unique())
        methods = sorted(sd["method"].unique())
        fig, axes = plt.subplots(1, len(obs_list), figsize=(5.2 * len(obs_list), 4), sharey=True, squeeze=False)
        w = 0.8 / max(len(dets), 1)
        for ax, obs in zip(axes[0], obs_list):
            for i, det in enumerate(dets):
                means, errs = [], []
                for m in methods:
                    r = sd[(sd.method == m) & (sd.observer == obs) & (sd.detector == det)]
                    if r.empty:
                        means.append(0); errs.append(0)
                    else:
                        r = r.iloc[0]
                        means.append(r["lead_mean_s"])
                        errs.append(0 if pd.isna(r["lead_ci_high"]) else r["lead_ci_high"] - r["lead_mean_s"])
                ax.bar(np.arange(len(methods)) + i * w, means, w, yerr=errs, capsize=2, label=det)
            ax.axhline(0, color="k", lw=0.5)
            ax.set_xticks(np.arange(len(methods)) + 0.4 - w / 2)
            ax.set_xticklabels(methods, rotation=30, ha="right")
            ax.set_title(f"observer: {obs} ({int(dur)} s sleeps)")
        axes[0][0].set_ylabel("lead time before wake (s)")
        axes[0][-1].legend(fontsize=7, ncol=2)
        fig.tight_layout()
        fig.savefig(os.path.join(out_dir, f"fig_lead_time_{int(dur)}s.png"), dpi=150)
        plt.close(fig)


def fig_fp(fp, out_dir):
    s = fp[fp["source"] == "ALL"]
    if s.empty:
        return
    obs_list = [o for o in OBSERVERS if o in set(s["observer"])]
    dets = list(s["detector"].unique())
    fig, ax = plt.subplots(figsize=(8, 4))
    w = 0.8 / max(len(obs_list), 1)
    for i, obs in enumerate(obs_list):
        r = s[s.observer == obs].set_index("detector").reindex(dets)
        err = [r["fp_per_hour"] - r["fp_per_hour_low"], r["fp_per_hour_high"] - r["fp_per_hour"]]
        ax.bar(np.arange(len(dets)) + i * w, r["fp_per_hour"], w, yerr=err, capsize=2, label=obs)
    ax.set_xticks(np.arange(len(dets)) + 0.4 - w / 2)
    ax.set_xticklabels(dets, rotation=30, ha="right")
    ax.set_ylabel("false alerts per hour (exact Poisson 95 % CI)")
    ax.legend(title="observer")
    fig.tight_layout()
    fig.savefig(os.path.join(out_dir, "fig_false_positives.png"), dpi=150)
    plt.close(fig)


def fig_evasion(ev_summary, out_dir, observer):
    s = ev_summary[ev_summary["observer"] == observer]
    if s.empty:
        return
    places = sorted(s["place"].unique())
    tags = list(dict.fromkeys(s["tag"]))
    dets = list(s["detector"].unique())
    fig, axes = plt.subplots(1, len(places), figsize=(6 * len(places), 4), sharey=True, squeeze=False)
    w = 0.8 / max(len(dets), 1)
    for ax, place in zip(axes[0], places):
        for i, det in enumerate(dets):
            v = [s[(s.place == place) & (s.tag == t) & (s.detector == det)]["detection_rate"].mean() for t in tags]
            ax.bar(np.arange(len(tags)) + i * w, v, w, label=det)
        ax.set_xticks(np.arange(len(tags)) + 0.4 - w / 2)
        ax.set_xticklabels(tags, rotation=30, ha="right")
        ax.set_title(f"binary placed in: {place}  (observer: {observer})")
        ax.set_ylim(0, 1.05)
    axes[0][0].set_ylabel("detected before wake")
    axes[0][-1].legend(fontsize=7, ncol=2)
    fig.tight_layout()
    fig.savefig(os.path.join(out_dir, "fig_evasion.png"), dpi=150)
    plt.close(fig)


# ------------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--main", default="data/main")
    ap.add_argument("--benign", nargs="*", default=["data/benign"])
    ap.add_argument("--evasion", default="data/evasion")
    ap.add_argument("--out", default="results")
    ap.add_argument("--evasion-observer", default="root", help="observer used for the evasion figure")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    pd.set_option("display.width", 200, "display.max_columns", 30)

    main_alerts = load_alerts(args.main)
    ev_alerts = load_alerts(args.evasion)
    benign_alerts = [load_alerts(d) for d in args.benign]
    detectors = detector_names(main_alerts, ev_alerts, *benign_alerts)

    # ---- main experiment: method x duration x observer x detector ----
    gt = read_csv(os.path.join(args.main, "ground_truth.csv"))
    if gt is not None and main_alerts:
        runs = detection_runs(gt, main_alerts, detectors)
        runs.to_csv(os.path.join(args.out, "detection_runs.csv"), index=False)
        summary = summarize(runs, ["method", "variant", "duration_s", "observer", "detector"])
        summary.to_csv(os.path.join(args.out, "detection_summary.csv"), index=False)
        print("\n== detection summary (method x duration x observer x detector) ==")
        print(summary.to_string(index=False))
        fig_detection(summary, args.out)
        fig_lead(summary, args.out)
        obs_table = observability(gt, args.main, args.out)
        if not obs_table.empty:
            print("\n== observability table ==")
            print(open(os.path.join(args.out, "observability_table.md")).read())
    else:
        print(f"[skip] no ground truth / alerts in {args.main} (run ./run_experiments.sh first)")

    # ---- false positives on benign data ----
    benign_dirs = [d for d in args.benign if os.path.isdir(d)]
    fp = false_positives(benign_dirs, detectors) if benign_dirs else pd.DataFrame()
    if not fp.empty:
        fp.to_csv(os.path.join(args.out, "false_positives.csv"), index=False)
        print("\n== false positives (ALL benign data) ==")
        print(fp[fp.source == "ALL"].to_string(index=False))
        fig_fp(fp, args.out)
    else:
        print("[skip] no benign data (run ./collect_benign.sh first)")

    # ---- overhead ----
    oh = overhead([args.main, args.evasion] + benign_dirs)
    if not oh.empty:
        oh.to_csv(os.path.join(args.out, "overhead.csv"), index=False)
        print("\n== monitor overhead ==")
        print(oh.to_string(index=False))

    # ---- evasion ----
    ev_gt = read_csv(os.path.join(args.evasion, "ground_truth.csv"))
    if ev_gt is not None and ev_alerts:
        p = ev_gt["param"].map(parse_param)
        ev_gt["tag"] = p.map(lambda d: d.get("tag", ""))
        ev_gt["place"] = p.map(lambda d: d.get("place", ""))
        runs = detection_runs(ev_gt, ev_alerts, detectors)
        runs = runs.merge(ev_gt[["run_id", "tag", "place"]], on="run_id")
        runs.to_csv(os.path.join(args.out, "evasion_runs.csv"), index=False)
        ev = summarize(runs, ["tag", "place", "observer", "detector"])
        ev.to_csv(os.path.join(args.out, "evasion_summary.csv"), index=False)
        print("\n== evasion: detection per trick, placement, observer, detector ==")
        print(ev.to_string(index=False))
        cost = (ev_gt.assign(cpu_pct=ev_gt["cpu_ms_pre_wake"] / (ev_gt["duration_s"] * 10.0))
                .groupby(["tag", "place"])
                .agg(runs=("run_id", "count"), wakeups_mean=("wakeups", "mean"),
                     cpu_ms_mean=("cpu_ms_pre_wake", "mean"), cpu_pct_mean=("cpu_pct", "mean"))
                .round(3).reset_index())
        cost.to_csv(os.path.join(args.out, "evasion_cost.csv"), index=False)
        print("\n== evasion cost for the attacker (wake-ups and CPU before the real wake) ==")
        print(cost.to_string(index=False))
        fig_evasion(ev, args.out, args.evasion_observer)
    else:
        print("[skip] no evasion data (run evasion/run_evasion.sh first)")

    print(f"\nall tables and figures written to {args.out}/")


if __name__ == "__main__":
    main()
