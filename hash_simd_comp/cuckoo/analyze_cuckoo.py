#!/usr/bin/env python3
"""
analyze_cuckoo.py - statistics, tables and figures for the hash_simd_comp /
d-ary cuckoo experiment.

    python3 cuckoo/analyze_cuckoo.py [results_dir] [figs_dir]
    (defaults: results, figs)

Inputs  (results_dir): bench.csv, correctness.csv, gather_ablation.csv,
                       load_factor.csv  (microbench.csv: raw, not used)
Outputs (results_dir): summary_bench.csv, summary_speedup.csv,
                       summary_netcost.csv, summary_microbench.csv,
                       summary_load_factor.csv, tables.md
        (figs_dir)   : cuckoo_fig_lookup.png, cuckoo_fig_speedup.png,
                       cuckoo_fig_netcost.png, cuckoo_fig_microbench.png

Statistics (same method as the Bloom analysis, scripts/analyze.py):
  - metric: BPF_PROG_TEST_RUN "duration" (kernel-measured ns/packet);
  - per cell: median over rounds, 95% bootstrap CI of the median
    (10 000 resamples, percentile);
  - speedup of v over eBPF = median(eBPF) / median(v); net cost =
    median(v) - median(noop); CIs by a paired bootstrap that resamples
    round indices jointly (all variants ran back to back in every round).
"""
import csv
import os
import sys
from collections import defaultdict

import numpy as np
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
RES = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "..", "results")
FIGS = sys.argv[2] if len(sys.argv) > 2 else os.path.join(HERE, "..", "figs")
os.makedirs(FIGS, exist_ok=True)

B = 10000
RNG = np.random.default_rng(20261206)
METRIC = "ns_per_pkt_kernel"

VARIANTS = ["ebpf", "kern", "enetstl", "noguard", "noop"]
LABEL = {
    "ebpf": "eBPF",
    "kern": "Kernel (scalar kfunc)",
    "enetstl": "eNetSTL (hash_simd_comp)",
    "noguard": "eNetSTL, no FPU guard (unsafe, aux.)",
    "noop": "no probe (fixed cost, aux.)",
}
# same palette / encoding as the Bloom figures
STYLE = {
    "ebpf": dict(color="#257de0", marker="o", ls="-"),
    "kern": dict(color="#f47230", marker="s", ls="-"),
    "enetstl": dict(color="#00b894", marker="D", ls="-"),
    "noguard": dict(color="#666666", marker="x", ls="--"),
    "noop": dict(color="#9c9c9c", marker=".", ls=":"),
}
WORKLOADS = ["hit", "miss"]
WL_TITLE = {"hit": "lookup hit (member keys)", "miss": "lookup miss (fresh keys)"}


def size_label(lg):
    b = (1 << lg) * 24
    return f"2^{lg} slots ({b / 2**20:.1f} MiB)" if b >= 2**20 else f"2^{lg} slots ({b >> 10} KiB)"


plt.rcParams.update({
    "font.size": 9,
    "axes.spines.top": False,
    "axes.spines.right": False,
    "axes.grid": True,
    "grid.color": "#e6e6e6",
    "grid.linewidth": 0.6,
    "axes.edgecolor": "#999999",
    "axes.labelcolor": "#191919",
    "xtick.color": "#666666",
    "ytick.color": "#666666",
    "lines.linewidth": 2,
    "lines.markersize": 6,
    "legend.frameon": False,
    "figure.dpi": 130,
})


def boot_median_ci(x):
    x = np.asarray(x)
    idx = RNG.integers(0, len(x), size=(B, len(x)))
    return np.percentile(np.median(x[idx], axis=1), [2.5, 97.5])


def paired_boot(a_by_round, b_by_round, fn):
    rounds = sorted(set(a_by_round) & set(b_by_round))
    a = np.array([a_by_round[r] for r in rounds])
    b = np.array([b_by_round[r] for r in rounds])
    idx = RNG.integers(0, len(rounds), size=(B, len(rounds)))
    vals = fn(np.median(a[idx], axis=1), np.median(b[idx], axis=1))
    return fn(np.median(a), np.median(b)), np.percentile(vals, [2.5, 97.5])


# ------------------------------------------------------------ correctness
corr = list(csv.DictReader(open(os.path.join(RES, "correctness.csv"))))
assert corr and all(r["ok"] == "1" for r in corr), "correctness failures"

# ------------------------------------------------------------ bench
data = defaultdict(dict)  # (load, d, lg, wl, v) -> {round: ns}
with open(os.path.join(RES, "bench.csv")) as f:
    for r in csv.DictReader(f):
        assert int(r["errors"]) == 0 and int(r["bad_val"]) == 0, r
        if r["workload"] == "miss":
            assert int(r["hits"]) == 0, r
        key = (int(r["load_pm"]), int(r["d"]), int(r["lg"]), r["workload"], r["variant"])
        data[key][int(r["round"])] = float(r[METRIC])

LOADS = sorted({k[0] for k in data})
DS = sorted({k[1] for k in data})
LGS = sorted({k[2] for k in data})
VS = [v for v in VARIANTS if any(k[4] == v for k in data)]

summary = {}
with open(os.path.join(RES, "summary_bench.csv"), "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["load_pm", "d", "lg", "table", "workload", "variant", "rounds",
                "median_ns", "ci_lo_ns", "ci_hi_ns", "median_mpps", "min_ns", "max_ns"])
    for (ld, d, lg, wl, v), dd in sorted(data.items()):
        x = np.array(list(dd.values()))
        med = float(np.median(x))
        lo, hi = boot_median_ci(x)
        summary[(ld, d, lg, wl, v)] = (med, lo, hi)
        w.writerow([ld, d, lg, size_label(lg), wl, v, len(x), f"{med:.2f}",
                    f"{lo:.2f}", f"{hi:.2f}", f"{1000 / med:.3f}",
                    f"{x.min():.0f}", f"{x.max():.0f}"])

speed = {}
with open(os.path.join(RES, "summary_speedup.csv"), "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["load_pm", "d", "lg", "workload", "variant", "baseline",
                "speedup", "ci_lo", "ci_hi", "significant"])
    for (ld, d, lg, wl, v) in sorted(data):
        for base in ("ebpf", "kern"):
            if v in ("noop", base) or (ld, d, lg, wl, base) not in data:
                continue
            s, (lo, hi) = paired_boot(data[(ld, d, lg, wl, base)], data[(ld, d, lg, wl, v)],
                                      lambda a, b: a / b)
            sig = "faster" if lo > 1 else ("slower" if hi < 1 else "n.s.")
            speed[(ld, d, lg, wl, v, base)] = (s, lo, hi, sig)
            w.writerow([ld, d, lg, wl, v, base, f"{s:.3f}", f"{lo:.3f}", f"{hi:.3f}", sig])

net = {}
with open(os.path.join(RES, "summary_netcost.csv"), "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["load_pm", "d", "lg", "workload", "variant", "net_ns", "ci_lo", "ci_hi"])
    for (ld, d, lg, wl, v) in sorted(data):
        if v == "noop" or (ld, d, lg, wl, "noop") not in data:
            continue
        s, (lo, hi) = paired_boot(data[(ld, d, lg, wl, v)], data[(ld, d, lg, wl, "noop")],
                                  lambda a, b: a - b)
        net[(ld, d, lg, wl, v)] = (s, lo, hi)
        w.writerow([ld, d, lg, wl, v, f"{s:.2f}", f"{lo:.2f}", f"{hi:.2f}"])
    # cost of the FPU guard = enetstl - noguard
    for (ld, d, lg, wl, v) in sorted(data):
        if v != "enetstl" or (ld, d, lg, wl, "noguard") not in data:
            continue
        s, (lo, hi) = paired_boot(data[(ld, d, lg, wl, "enetstl")], data[(ld, d, lg, wl, "noguard")],
                                  lambda a, b: a - b)
        net[(ld, d, lg, wl, "fpu_guard")] = (s, lo, hi)
        w.writerow([ld, d, lg, wl, "fpu_guard(enetstl-noguard)", f"{s:.2f}", f"{lo:.2f}", f"{hi:.2f}"])

# ------------------------------------------------------------ microbench
# gather_ablation.csv: test_hash_simd_comp --bench, 3 repetitions each of
# the real probe (vpgatherdd) and an ablation build that loads the d slot
# signatures with scalar loads; medians over the repetitions.
# (microbench.csv = one earlier run of the same benchmark, kept as raw data.)
mbr = defaultdict(list)
with open(os.path.join(RES, "gather_ablation.csv")) as f:
    for r in csv.DictReader(f):
        mbr[(r["workload"], int(r["d"]), r["probe"], r["mode"])].append(float(r["ns_per_lookup"]))
mb = {}
for wl in WORKLOADS:
    for d in sorted({k[1] for k in mbr}):
        mb[(wl, d)] = {
            "scalar": float(np.median(mbr[(wl, d, "gather", "scalar")] + mbr[(wl, d, "nogather", "scalar")])),
            "simd": float(np.median(mbr[(wl, d, "gather", "simd")])),
            "simd_scalarload": float(np.median(mbr[(wl, d, "nogather", "simd")])),
            "reps": len(mbr[(wl, d, "gather", "simd")]),
        }
with open(os.path.join(RES, "summary_microbench.csv"), "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["workload", "d", "reps", "scalar_ns", "simd_gather_ns", "simd_scalarload_ns", "scalar_over_simd"])
    for (wl, d), m in sorted(mb.items()):
        w.writerow([wl, d, m["reps"], f"{m['scalar']:.2f}", f"{m['simd']:.2f}",
                    f"{m['simd_scalarload']:.2f}", f"{m['scalar'] / m['simd']:.2f}"])

# ------------------------------------------------------------ load factor
lf = defaultdict(list)
with open(os.path.join(RES, "load_factor.csv")) as f:
    for r in csv.DictReader(f):
        lf[(int(r["d"]), r["hash"])].append(float(r["load_at_first_failure"]))
with open(os.path.join(RES, "summary_load_factor.csv"), "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["d", "hash", "trials", "mean_load", "min_load", "max_load"])
    for (d, h), x in sorted(lf.items()):
        w.writerow([d, h, len(x), f"{np.mean(x):.4f}", f"{min(x):.4f}", f"{max(x):.4f}"])

# ------------------------------------------------------------ tables.md
out = []
out.append("<!-- generated by cuckoo/analyze_cuckoo.py; do not edit -->\n")
out.append("### Correctness (results/correctness.csv)\n")
out.append("| load | d | slots | n | variant | table == ref | kicks (ref) | dropped (ref) | member hits | fresh hits | ok |")
out.append("|---|---|---|---|---|---|---|---|---|---|---|")
for r in corr:
    out.append(f"| {int(r['load_pm']) / 1000:.2f} | {r['d']} | 2^{r['lg']} | {r['n']} | {r['variant']} | "
               f"{'yes' if r['table_equal_ref'] == '1' else 'NO'} | {r['kicks']} ({r['ref_kicks']}) | "
               f"{r['dropped']} ({r['ref_dropped']}) | {r['member_hits']}/{r['member_lookups']} | "
               f"{r['fresh_hits']}/{r['fresh_lookups']} | {'OK' if r['ok'] == '1' else 'FAIL'} |")
out.append("")
for ld in LOADS:
    out.append(f"### Median ns/packet (kernel duration) [95% CI], load {ld / 1000:.2f}\n")
    out.append("| d | slots | workload | " + " | ".join(VS) + " | eNetSTL / eBPF speedup |")
    out.append("|---|---|---|" + "---|" * len(VS) + "---|")
    for d in DS:
        for lg in LGS:
            for wl in WORKLOADS:
                if (ld, d, lg, wl, "ebpf") not in summary:
                    continue
                cells = []
                for v in VS:
                    m, lo, hi = summary[(ld, d, lg, wl, v)]
                    cells.append(f"{m:.1f} [{lo:.1f}, {hi:.1f}]")
                s = speed.get((ld, d, lg, wl, "enetstl", "ebpf"))
                sp = f"{s[0]:.2f}× [{s[1]:.2f}, {s[2]:.2f}] {s[3]}" if s else "-"
                out.append(f"| {d} | 2^{lg} | {wl} | " + " | ".join(cells) + f" | {sp} |")
    out.append("")
out.append("### Net probe cost = variant − noop, ns [95% CI]; FPU guard = enetstl − noguard\n")
out.append("| load | d | slots | workload | ebpf | kern | enetstl | noguard | FPU guard |")
out.append("|---|---|---|---|---|---|---|---|---|")
for ld in LOADS:
    for d in DS:
        for lg in LGS:
            for wl in WORKLOADS:
                if (ld, d, lg, wl, "ebpf") not in net:
                    continue
                cells = []
                for v in ("ebpf", "kern", "enetstl", "noguard", "fpu_guard"):
                    c = net.get((ld, d, lg, wl, v))
                    cells.append(f"{c[0]:.1f} [{c[1]:.1f}, {c[2]:.1f}]" if c else "-")
                out.append(f"| {ld / 1000:.2f} | {d} | 2^{lg} | {wl} | " + " | ".join(cells) + " |")
out.append("")
out.append("### User-space microbenchmark (results/gather_ablation.csv; 2^16 slots, load 0.45; median of 3 runs)\n")
out.append("| workload | d | scalar ns | AVX2 + gather ns | AVX2 + scalar loads ns (ablation) | scalar / AVX2 |")
out.append("|---|---|---|---|---|---|")
for (wl, d), m in sorted(mb.items()):
    out.append(f"| {wl} | {d} | {m['scalar']:.1f} | {m['simd']:.1f} | {m['simd_scalarload']:.1f} | {m['scalar'] / m['simd']:.2f} |")
out.append("")
out.append("### Load at the first failed insertion walk (500 kicks, 2^16 slots; results/load_factor.csv)\n")
out.append("| d | ideal random hashes | XXH32, random keys | XXH32, structured keys |")
out.append("|---|---|---|---|")
for d in sorted({k[0] for k in lf}):
    c = [f"{np.mean(lf[(d, h)]):.4f}" for h in ("ideal_random", "xxh32_random_keys", "xxh32_structured_keys")]
    out.append(f"| {d} | " + " | ".join(c) + " |")
out.append("")
open(os.path.join(RES, "tables.md"), "w").write("\n".join(out) + "\n")

# ------------------------------------------------------------ figures
for ld in LOADS:
    ds = [d for d in DS if (ld, d, LGS[0], "hit", "ebpf") in summary]
    fig, axes = plt.subplots(len(WORKLOADS), len(LGS), figsize=(3.2 * len(LGS), 2.7 * len(WORKLOADS)),
                             sharex=True, squeeze=False)
    for i, wl in enumerate(WORKLOADS):
        for j, lg in enumerate(LGS):
            ax = axes[i][j]
            for v in VS:
                y = [summary[(ld, d, lg, wl, v)] for d in ds]
                med = np.array([t[0] for t in y])
                err = np.array([[t[0] - t[1] for t in y], [t[2] - t[0] for t in y]])
                ax.errorbar(ds, med, yerr=err, label=LABEL[v], capsize=2, **STYLE[v])
            ax.set_title(f"{WL_TITLE[wl]}\n{size_label(lg)}", fontsize=8.5)
            ax.set_xticks(ds)
            ax.set_ylim(bottom=0)
            if j == 0:
                ax.set_ylabel("ns / packet (median, 95% CI)")
            if i == len(WORKLOADS) - 1:
                ax.set_xlabel("d (hash functions / candidates)")
    h, l = axes[0][0].get_legend_handles_labels()
    fig.legend(h, l, loc="lower center", ncol=3, bbox_to_anchor=(0.5, -0.06))
    fig.suptitle(f"d-ary cuckoo lookup, load {ld / 1000:.2f}: BPF_PROG_TEST_RUN, 64 B packets", fontsize=10)
    fig.tight_layout()
    fig.savefig(os.path.join(FIGS, f"cuckoo_fig_lookup_load{ld}.png"), bbox_inches="tight")
    plt.close(fig)

# speedup of eNetSTL (and noguard, kern) over eBPF
fig, axes = plt.subplots(len(LOADS), len(WORKLOADS), figsize=(4.2 * len(WORKLOADS), 2.8 * len(LOADS)),
                         squeeze=False)
for i, ld in enumerate(LOADS):
    for j, wl in enumerate(WORKLOADS):
        ax = axes[i][j]
        ds = [d for d in DS if (ld, d, LGS[0], wl, "ebpf") in summary]
        xs = np.arange(len(ds))
        width = 0.8 / len(LGS)
        shades = ["#7fdcc9", "#00b894", "#006e58"]
        for t, lg in enumerate(LGS):
            s = [speed[(ld, d, lg, wl, "enetstl", "ebpf")] for d in ds]
            ax.bar(xs + (t - (len(LGS) - 1) / 2) * width, [x[0] for x in s], width * 0.9,
                   yerr=[[x[0] - x[1] for x in s], [x[2] - x[0] for x in s]], capsize=2,
                   color=shades[t % 3], edgecolor="white", linewidth=0.8, label=size_label(lg))
        ax.axhline(1, color="#191919", lw=0.8)
        ax.set_xticks(xs, [f"d={d}" for d in ds])
        ax.set_ylabel("eBPF / eNetSTL time (×)")
        ax.set_title(f"load {ld / 1000:.2f}, {WL_TITLE[wl]}", fontsize=8.5)
        ax.set_ylim(0, max(ax.get_ylim()[1], 1.25))
        ax.text(0.01, 0.98, "above the line (> 1): eNetSTL faster", transform=ax.transAxes, va="top",
                fontsize=7, color="#666666")
h, l = axes[0][0].get_legend_handles_labels()
fig.legend(h, l, loc="lower center", ncol=3, bbox_to_anchor=(0.5, -0.05))
fig.suptitle("Speedup of eNetSTL hash_simd_comp over pure eBPF (paired bootstrap 95% CI)", fontsize=10)
fig.tight_layout()
fig.savefig(os.path.join(FIGS, "cuckoo_fig_speedup.png"), bbox_inches="tight")
plt.close(fig)

# net probe cost (variant - noop) for the middle table size
lgm = LGS[len(LGS) // 2]
fig, axes = plt.subplots(len(LOADS), len(WORKLOADS), figsize=(4.2 * len(WORKLOADS), 2.8 * len(LOADS)),
                         squeeze=False)
for i, ld in enumerate(LOADS):
    for j, wl in enumerate(WORKLOADS):
        ax = axes[i][j]
        ds = [d for d in DS if (ld, d, lgm, wl, "ebpf") in net]
        for v in ("ebpf", "kern", "enetstl", "noguard"):
            y = [net[(ld, d, lgm, wl, v)] for d in ds]
            ax.errorbar(ds, [t[0] for t in y], yerr=[[t[0] - t[1] for t in y], [t[2] - t[0] for t in y]],
                        label=LABEL[v], capsize=2, **STYLE[v])
        ax.set_xticks(ds)
        ax.set_ylim(bottom=0)
        ax.set_xlabel("d")
        ax.set_ylabel("ns / packet above noop")
        ax.set_title(f"load {ld / 1000:.2f}, {WL_TITLE[wl]}, {size_label(lgm)}", fontsize=8.5)
h, l = axes[0][0].get_legend_handles_labels()
fig.legend(h, l, loc="lower center", ncol=2, bbox_to_anchor=(0.5, -0.07))
fig.suptitle("Net cost of the cuckoo probe (variant − noop)", fontsize=10)
fig.tight_layout()
fig.savefig(os.path.join(FIGS, "cuckoo_fig_netcost.png"), bbox_inches="tight")
plt.close(fig)

# user-space microbenchmark
fig, axes = plt.subplots(1, 2, figsize=(8, 2.8))
for j, wl in enumerate(WORKLOADS):
    ax = axes[j]
    ds = sorted(d for (w, d) in mb if w == wl)
    ax.plot(ds, [mb[(wl, d)]["scalar"] for d in ds], label="scalar (lazy)", **STYLE["kern"])
    ax.plot(ds, [mb[(wl, d)]["simd"] for d in ds], label="AVX2 (one batch + gather)", **STYLE["enetstl"])
    ax.plot(ds, [mb[(wl, d)]["simd_scalarload"] for d in ds], label="AVX2, scalar loads (ablation)",
            color="#666666", marker="x", ls="--")
    ax.set_xticks(ds)
    ax.set_ylim(bottom=0)
    ax.set_xlabel("d")
    ax.set_ylabel("ns / lookup")
    ax.set_title(f"user space, {WL_TITLE[wl]}", fontsize=8.5)
h, l = axes[0].get_legend_handles_labels()
fig.legend(h, l, loc="lower center", ncol=3, bbox_to_anchor=(0.5, -0.08))
fig.suptitle("hash_simd_comp in user space, no FPU guard (2^16 slots, load 0.45; median of 3 runs)", fontsize=10)
fig.tight_layout()
fig.savefig(os.path.join(FIGS, "cuckoo_fig_microbench.png"), bbox_inches="tight")
plt.close(fig)

print("ok:", RES, FIGS)
