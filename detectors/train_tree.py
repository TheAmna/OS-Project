#!/usr/bin/env python3
"""
train_tree.py - train the decision-tree detector offline and hard-code it in C.

Steps
  1. Load the feature files written by bin/detectors (-f), one per observer.
       <dir>/features_<observer>.csv  (only rows where the process was in state S)
  2. Label rows: 1 = a test sleeper BEFORE its wake time (ground_truth.csv, variant
     "plain"); 0 = everything else (benign data + other processes of the main runs).
     Rows of evasive sleepers and rows after a sleeper's wake time are left out.
  3. Leave-one-method-out (LOMO): train on four sleep methods, test on the fifth.
     Done once with all features and once WITHOUT the 'origin' feature (a stricter
     test, because every test sleeper runs from /tmp).
  4. Train the final tree on everything and write detectors/tree_rules.h
     (nested C if/else rules, one tree per observer).

Usage
  python3 detectors/train_tree.py --main data/main --benign data/benign \
          [--benign data/benign_machine2] [--max-depth 4]
Then rebuild and re-run the detectors:
  make && scripts/run_detectors.sh data/main   (and data/benign, data/evasion)
"""
import argparse
import os
import sys
import zlib

import numpy as np
import pandas as pd
from sklearn.tree import DecisionTreeClassifier, export_text

FEATURES = ["age_s", "asleep_s", "cpu_ticks", "io_bytes", "syscalls", "vol_ctxt",
            "nonvol_ctxt", "nthreads", "timer_wait", "timerfd_ms", "sleep_req_ms",
            "origin", "ppid1"]                       # must match FEAT_NAMES in detectors.c
OBSERVERS = ["other", "same", "root"]
METHODS = ["nanosleep", "timerfd", "futex", "poll", "trigger_file"]


def load_features(directory, observer):
    path = os.path.join(directory, f"features_{observer}.csv")
    if not os.path.exists(path):
        return None
    df = pd.read_csv(path)
    df["source"] = directory
    return df


def label_main(df, gt):
    """Label rows of the main experiment using the ground truth."""
    df = df.copy()
    df["label"] = 0
    df["method"] = ""
    for _, g in gt.iterrows():
        same_pid = (df["pid"] == g["pid"]) & (df["ts"] >= g["start_epoch"] - 2)
        if g["variant"] != "plain":
            df.loc[same_pid, "label"] = -1                      # evasive: not for training
            continue
        before = same_pid & (df["ts"] <= g["wake_epoch"])
        after = same_pid & (df["ts"] > g["wake_epoch"])
        df.loc[before, ["label", "method"]] = [1, g["method"]]
        df.loc[after, "label"] = -1
    return df


def build_dataset(main_dir, benign_dirs, observer):
    parts = []
    gt_path = os.path.join(main_dir, "ground_truth.csv")
    main = load_features(main_dir, observer)
    if main is not None and os.path.exists(gt_path):
        parts.append(label_main(main, pd.read_csv(gt_path)))
    for b in benign_dirs:
        d = load_features(b, observer)
        if d is not None:
            d["label"] = 0
            d["method"] = ""
            parts.append(d)
    if not parts:
        return None
    df = pd.concat(parts, ignore_index=True)
    df = df[df["label"] >= 0].reset_index(drop=True)
    df["group"] = df["source"] + ":" + df["pid"].astype(str) + ":" + df["start_ticks"].astype(str)
    return df


def is_test_group(group):
    return zlib.crc32(group.encode()) % 4 == 0                  # ~25 % of negative processes


def new_tree(max_depth):
    return DecisionTreeClassifier(max_depth=max_depth, min_samples_leaf=5,
                                  class_weight="balanced", random_state=0)


def lomo(df, features, max_depth, observer, tag):
    rows = []
    neg_test_mask = df["group"].map(is_test_group)
    for held in METHODS:
        pos_train = (df["label"] == 1) & (df["method"] != held)
        neg_train = (df["label"] == 0) & ~neg_test_mask
        train = df[pos_train | neg_train]
        test_pos = df[(df["label"] == 1) & (df["method"] == held)]
        test_neg = df[(df["label"] == 0) & neg_test_mask]
        if train["label"].nunique() < 2 or test_pos.empty:
            continue
        clf = new_tree(max_depth).fit(train[features], train["label"])
        pos_pred = clf.predict(test_pos[features])
        neg_pred = clf.predict(test_neg[features]) if len(test_neg) else np.array([])
        flagged = test_pos.assign(pred=pos_pred).groupby("group")["pred"].max()
        neg_flagged = (test_neg.assign(pred=neg_pred).groupby("group")["pred"].max()
                       if len(test_neg) else pd.Series(dtype=int))
        rows.append(dict(observer=observer, features=tag, held_out_method=held,
                         runs=len(flagged), runs_detected=int(flagged.sum()),
                         run_recall=round(float(flagged.mean()), 3),
                         row_recall=round(float(pos_pred.mean()), 3),
                         neg_processes_test=len(neg_flagged),
                         neg_processes_flagged=int(neg_flagged.sum()),
                         neg_row_fpr=round(float(neg_pred.mean()), 4) if len(neg_pred) else float("nan")))
    return rows


def tree_to_c(clf, features, func_name, indent=1):
    t = clf.tree_
    lines = [f"static int {func_name}(const double *f)", "{"]

    def walk(node, depth):
        pad = "    " * depth
        if t.children_left[node] == -1:
            lines.append(f"{pad}return {int(np.argmax(t.value[node][0]))};")
            return
        idx, thr = int(t.feature[node]), float(t.threshold[node])
        lines.append(f"{pad}if (f[{idx}] <= {thr:.4f}) {{ /* {features[idx]} */")
        walk(t.children_left[node], depth + 1)
        lines.append(f"{pad}}} else {{")
        walk(t.children_right[node], depth + 1)
        lines.append(f"{pad}}}")

    walk(0, indent)
    lines.append("}")
    return "\n".join(lines)


FALLBACK = """static int {name}(const double *f)
{{
    /* no training data for this observer: hand-written default rule */
    return f[11] > 0.5 && f[2] <= 5.0;
}}"""


def write_header(path, trees, features):
    out = ["/* tree_rules.h - GENERATED by detectors/train_tree.py. Do not edit by hand.",
           " * obs: 0 = other user, 1 = same user, 2 = root",
           " * f[] feature order: " + ", ".join(f"{i}={n}" for i, n in enumerate(features)),
           " */", "#ifndef TREE_RULES_H", "#define TREE_RULES_H",
           f"#define TREE_NFEAT {len(features)}", ""]
    for obs in OBSERVERS:
        name = f"tree_{obs}"
        out.append(tree_to_c(trees[obs], features, name) if obs in trees
                   else FALLBACK.format(name=name))
        out.append("")
    out += ["static int tree_predict(int obs, const double *f)", "{",
            "    switch (obs) {",
            "    case 0: return tree_other(f);",
            "    case 1: return tree_same(f);",
            "    default: return tree_root(f);",
            "    }", "}", "", "#endif", ""]
    with open(path, "w") as fh:
        fh.write("\n".join(out))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--main", default="data/main", help="directory of the main experiment")
    ap.add_argument("--benign", nargs="+", default=["data/benign"], help="benign data directories")
    ap.add_argument("--max-depth", type=int, default=4)
    ap.add_argument("--out-header", default="detectors/tree_rules.h")
    ap.add_argument("--lomo-csv", default="results/lomo_results.csv")
    args = ap.parse_args()

    trees, lomo_rows = {}, []
    for obs in OBSERVERS:
        df = build_dataset(args.main, args.benign, obs)
        if df is None or (df["label"] == 1).sum() == 0 or (df["label"] == 0).sum() == 0:
            print(f"[{obs}] not enough labelled data (need positives from {args.main} "
                  f"and negatives); keeping the default rule")
            continue
        print(f"[{obs}] rows: {int((df.label == 1).sum())} positive, {int((df.label == 0).sum())} negative")

        lomo_rows += lomo(df, FEATURES, args.max_depth, obs, "all")
        lomo_rows += lomo(df, [f for f in FEATURES if f != "origin"], args.max_depth, obs, "no_origin")

        clf = new_tree(args.max_depth).fit(df[FEATURES], df["label"])
        trees[obs] = clf
        print(export_text(clf, feature_names=FEATURES))

    if not trees:
        sys.exit("no tree trained - run the main experiment and the benign collection first")

    os.makedirs(os.path.dirname(args.lomo_csv) or ".", exist_ok=True)
    lomo_df = pd.DataFrame(lomo_rows)
    lomo_df.to_csv(args.lomo_csv, index=False)
    print("\nLeave-one-method-out results:")
    print(lomo_df.to_string(index=False))
    write_header(args.out_header, trees, FEATURES)
    print(f"\nwrote {args.out_header}  ->  now run: make && scripts/run_detectors.sh <dir>")


if __name__ == "__main__":
    main()
