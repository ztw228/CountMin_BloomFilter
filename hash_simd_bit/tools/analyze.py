#!/usr/bin/env python3
"""Aggregate hash_simd_bit benchmark rounds and draw the figures.

Usage:
  python3 hash_simd_bit/tools/analyze.py hash_simd_bit/results

Input : results/<round>/<exp>_std.csv  (written by bench_suite/run_bench.sh)
Output: results/combined/<exp>_std.csv  mean over rounds of the per-round
        means; std_ns = standard deviation BETWEEN rounds (each round is a
        fresh program load, so this is the more honest spread)
        results/combined/<exp>_std_*.png  (bench_suite/plot_bench.py style)
        results/summary.md  tables used in README.md
"""
import csv
import os
import statistics as st
import subprocess
import sys
from collections import OrderedDict, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
PLOT = os.path.join(REPO, "bench_suite", "plot_bench.py")
CONF_DIRS = [os.path.join(REPO, "hash_simd_bit", "configs"),
             os.path.join(REPO, "bench_suite", "configs")]

EXPS = ["micro_hsb_set", "micro_hsb_test",
        "exp5_countmin", "exp5_countmin_fix",
        "exp_bloom_ins", "exp_bloom_hit", "exp_bloom_miss",
        "exp_bloom_msweep_ins", "exp_bloom_msweep_hit", "exp_bloom_msweep_miss",
        "exp_bloom_testvariant_hit", "exp_bloom_testvariant_miss"]


def plot_script(out):
    """bench_suite/plot_bench.py with the figure title saying VMware
    instead of QEMU/KVM (the team's script is left untouched)."""
    dst = os.path.join(out, ".plot_bench_vmware.py")
    with open(PLOT, encoding="utf-8") as f:
        src = f.read().replace("eNetSTL QEMU/KVM Reproduction", "eNetSTL VMware Reproduction")
    with open(dst, "w", encoding="utf-8") as f:
        f.write(src)
    return dst


def speedup_figure(table, out):
    """eBPF / eNetSTL per k for every experiment on one axis (ratio, so the
    different ns scales of CMS and Bloom share one y-axis)."""
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("matplotlib missing: skip speedup figure")
        return
    series = [  # (label, exp, mode, color, marker, linestyle)
        ("CMS, author's eNetSTL call", "exp5_countmin", "eNetSTL", "#257de0", "o", "--"),
        ("CMS, fixed column_shift", "exp5_countmin_fix", "eNetSTL-fix", "#257de0", "o", "-"),
        ("Bloom insert", "exp_bloom_ins", "eNetSTL", "#f47230", "s", "-"),
        ("Bloom lookup hit", "exp_bloom_hit", "eNetSTL", "#00b894", "^", "-"),
        ("Bloom lookup miss", "exp_bloom_miss", "eNetSTL", "#ee7fac", "v", "-"),
    ]
    fig, ax = plt.subplots(figsize=(10, 5), dpi=150)
    ax.axhline(1.0, color="#999999", lw=1, label="eBPF baseline (= 1)")
    for label, exp, mode, col, mk, ls in series:
        d = table.get(exp, {})
        xs, ys = [], []
        for k in ("2", "4", "6", "8"):
            if (k, mode) in d and (k, "eBPF") in d:
                xs.append(int(k))
                ys.append(d[(k, "eBPF")][0] / d[(k, mode)][0])
        if not xs:
            continue
        ax.plot(xs, ys, ls, color=col, marker=mk, ms=8, lw=2, label=label)
    ax.set_xticks([2, 4, 6, 8])
    ax.set_xlim(1.6, 8.4)
    ax.set_xlabel("Number of hash functions (k)", color="#191919")
    ax.set_ylabel("Speedup of eNetSTL over eBPF (x)", color="#191919")
    ax.set_title("Count-min Sketch vs Bloom Filter: eNetSTL / eBPF speedup (VMware, 3 rounds)",
                 fontsize=11, color="#191919")
    ax.grid(axis="y", color="#e5e5e5", lw=0.8)
    for sp in ("top", "right"):
        ax.spines[sp].set_visible(False)
    ax.legend(loc="upper left", bbox_to_anchor=(1.01, 1.0), fontsize=8, frameon=False)
    fig.tight_layout()
    fig.savefig(os.path.join(out, "speedup_cms_vs_bloom.png"))
    print("Generated:", os.path.join(out, "speedup_cms_vs_bloom.png"))


def read_csv(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def main():
    res = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else
                          os.path.join(REPO, "hash_simd_bit", "results"))
    rounds = sorted(d for d in os.listdir(res)
                    if d.startswith(("round", "micro_round")) and os.path.isdir(os.path.join(res, d)))
    out = os.path.join(res, "combined")
    os.makedirs(out, exist_ok=True)
    table = {}  # exp -> OrderedDict[(x, mode)] -> (mean, sd, [round means])
    for exp in EXPS:
        acc = OrderedDict()
        for r in rounds:
            p = os.path.join(res, r, f"{exp}_std.csv")
            if not os.path.isfile(p):
                continue
            for row in read_csv(p):
                acc.setdefault((row["x_val"], row["mode"]), []).append(float(row["mean_ns"]))
        if not acc:
            continue
        table[exp] = OrderedDict()
        rows = []
        for (x, mode), vals in acc.items():
            m = st.mean(vals)
            sd = st.stdev(vals) if len(vals) > 1 else 0.0
            table[exp][(x, mode)] = (m, sd, vals)
            mpps = [1000.0 / v for v in vals]
            rows.append({"x_val": x, "mode": mode, "obj_path": "-", "bench_mode": "std",
                         "mean_ns": f"{m:.2f}", "std_ns": f"{sd:.2f}",
                         "mean_mpps": f"{st.mean(mpps):.2f}",
                         "std_mpps": f"{(st.stdev(mpps) if len(mpps) > 1 else 0):.2f}",
                         "retval": "1"})
        csv_path = os.path.join(out, f"{exp}_std.csv")
        with open(csv_path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)
        conf = next((os.path.join(d, f"{exp}.conf") for d in CONF_DIRS
                     if os.path.isfile(os.path.join(d, f"{exp}.conf"))), None)
        cmd = [sys.executable, plot_script(out), csv_path, "--outdir", out]
        if conf:
            cmd += ["--config", conf]
        subprocess.run(cmd, check=False)

    speedup_figure(table, out)

    # ---------- summary.md ----------
    lines = ["# hash_simd_bit results (mean of 3 rounds per experiment: micro_hsb_* use micro_round1-3, all others round1-3)", "",
             "ns/pkt, kern_avg of BPF_PROG_TEST_RUN, 2M pkts x 5 trials per round;",
             "+-: standard deviation between rounds; speedup = eBPF / mode.", ""]
    for exp, data in table.items():
        modes = list(OrderedDict.fromkeys(m for (_, m) in data))
        xs = list(OrderedDict.fromkeys(x for (x, _) in data))
        lines += [f"## {exp}", "",
                  "| x | " + " | ".join(modes) + " | " +
                  " | ".join(f"{m} vs eBPF" for m in modes if m != "eBPF") + " |",
                  "| :-: |" + " :-: |" * (2 * len(modes) - 1)]
        for x in xs:
            cells, sp = [], []
            base = data.get((x, "eBPF"), (None,))[0]
            for m in modes:
                if (x, m) in data:
                    mean, sd, _ = data[(x, m)]
                    cells.append(f"{mean:.1f} +- {sd:.1f}")
                    if m != "eBPF":
                        sp.append(f"{base / mean:.2f}x" if base else "-")
                else:
                    cells.append("-")
                    if m != "eBPF":
                        sp.append("-")
            lines.append(f"| {x} | " + " | ".join(cells) + " | " + " | ".join(sp) + " |")
        lines.append("")
    with open(os.path.join(res, "summary.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    print("\n".join(lines))


if __name__ == "__main__":
    main()
