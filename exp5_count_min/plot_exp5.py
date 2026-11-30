#!/usr/bin/env python3
"""
Plot eNetSTL exp5 (Count-min Sketch) benchmark results in the style of
EuroSys '25 Figure 3(e) (Throughput Mpps) and Figure 5 (Avg Time ns/pkt).

Automatically uses matplotlib if installed, otherwise falls back to pycairo
(vector anti-aliased rendering with paper-style hatched bars).

Usage:
  python3 plot_exp5.py [csv_path] [out_dir]
"""

import csv
import math
import os
import sys
from collections import defaultdict


def load_results(csv_path):
    data = defaultdict(dict)
    hash_nums = set()
    with open(csv_path, newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            h = int(row["hash_num"])
            mode = row["mode"]
            hash_nums.add(h)
            data[mode][h] = {
                "mean_ns": float(row["mean_ns"]),
                "std_ns": float(row["std_ns"]),
                "mean_mpps": float(row["mean_mpps"]),
                "std_mpps": float(row["std_mpps"]),
            }
    return sorted(hash_nums), data


# ---------------------------------------------------------------------------
# Backend 1: pycairo (zero-extra-dependency crisp vector rendering)
# ---------------------------------------------------------------------------
def _draw_hatched_bar_cairo(ctx, x, y, w, h, rgb, hatch_type):
    # White fill
    ctx.save()
    ctx.rectangle(x, y, w, h)
    ctx.set_source_rgb(1.0, 1.0, 1.0)
    ctx.fill_preserve()
    ctx.clip()

    # Hatch lines inside clipped bar
    ctx.set_source_rgb(*rgb)
    ctx.set_line_width(1.35)
    step = 7.0
    diag = w + h + 20.0
    if hatch_type in ("/", "x"):
        d = -h
        while d < diag:
            ctx.move_to(x + d, y + h)
            ctx.line_to(x + d + h, y)
            d += step
        ctx.stroke()
    if hatch_type in ("\\", "x"):
        d = -h
        while d < diag:
            ctx.move_to(x + d, y)
            ctx.line_to(x + d + h, y + h)
            d += step
        ctx.stroke()
    ctx.restore()

    # Crisp border
    ctx.save()
    ctx.rectangle(x, y, w, h)
    ctx.set_source_rgb(*rgb)
    ctx.set_line_width(2.0)
    ctx.stroke()
    ctx.restore()


def _text_centered(ctx, text, cx, cy, size=13, bold=False, color=(0.12, 0.12, 0.12)):
    import cairo
    ctx.save()
    weight = cairo.FONT_WEIGHT_BOLD if bold else cairo.FONT_WEIGHT_NORMAL
    ctx.select_font_face("DejaVu Sans", cairo.FONT_SLANT_NORMAL, weight)
    ctx.set_font_size(size)
    ext = ctx.text_extents(text)
    ctx.set_source_rgb(*color)
    ctx.move_to(cx - ext.width / 2.0 - ext.x_bearing, cy - ext.height / 2.0 - ext.y_bearing)
    ctx.show_text(text)
    ctx.restore()


def _text_right(ctx, text, rx, cy, size=12, color=(0.2, 0.2, 0.2)):
    import cairo
    ctx.save()
    ctx.select_font_face("DejaVu Sans", cairo.FONT_SLANT_NORMAL, cairo.FONT_WEIGHT_NORMAL)
    ctx.set_font_size(size)
    ext = ctx.text_extents(text)
    ctx.set_source_rgb(*color)
    ctx.move_to(rx - ext.width - ext.x_bearing, cy - ext.height / 2.0 - ext.y_bearing)
    ctx.show_text(text)
    ctx.restore()


def _draw_panel_cairo(ctx, px, py, pw, ph, hash_nums, data, metric_key, err_key,
                      ylabel, title, show_speedup=False):
    import cairo

    # Plot area margins inside panel
    ml, mr, mt, mb = 78, 26, 62, 62
    gx, gy = px + ml, py + mt
    gw, gh = pw - ml - mr, ph - mt - mb

    modes = [
        ("eBPF", (0.28, 0.42, 0.62), "/"),
        ("Kernel", (0.76, 0.27, 0.27), "\\"),
        ("eNetSTL", (0.88, 0.56, 0.05), "x"),
    ]

    raw_max = max(
        data[m][h][metric_key] + data[m][h][err_key]
        for m, _, _ in modes
        for h in hash_nums
    )
    # Choose clean rounded y-axis ceiling
    step_candidates = [5, 10, 15, 20, 25]
    target_max = raw_max * (1.28 if show_speedup else 1.22)
    y_step = 10
    for sc in step_candidates:
        if target_max / sc <= 7:
            y_step = sc
            break
    ymax = math.ceil(target_max / y_step) * y_step

    # Panel title
    _text_centered(ctx, title, gx + gw / 2.0, py + 24, size=15.5, bold=True)

    # Horizontal grid lines & Y ticks
    y_val = 0
    while y_val <= ymax:
        yy = gy + gh - (y_val / ymax) * gh
        if y_val > 0:
            ctx.save()
            ctx.set_source_rgba(0.75, 0.75, 0.75, 0.7)
            ctx.set_dash([5.0, 4.0])
            ctx.set_line_width(1.0)
            ctx.move_to(gx, yy)
            ctx.line_to(gx + gw, yy)
            ctx.stroke()
            ctx.restore()
        _text_right(ctx, f"{y_val:g}", gx - 10, yy, size=12)
        y_val += y_step

    # Axes
    ctx.save()
    ctx.set_source_rgb(0.2, 0.2, 0.2)
    ctx.set_line_width(1.6)
    ctx.move_to(gx, gy)
    ctx.line_to(gx, gy + gh)
    ctx.line_to(gx + gw, gy + gh)
    ctx.stroke()
    ctx.restore()

    # Y-axis label (rotated)
    ctx.save()
    ctx.translate(px + 22, gy + gh / 2.0)
    ctx.rotate(-math.pi / 2.0)
    _text_centered(ctx, ylabel, 0, 0, size=13.5, bold=True)
    ctx.restore()

    # X-axis label
    _text_centered(ctx, "Number of hash functions", gx + gw / 2.0, py + ph - 18, size=13.5, bold=True)

    # Grouped bars
    n_groups = len(hash_nums)
    group_w = gw / n_groups
    bar_w = min(group_w * 0.24, 38.0)
    gap = 4.0

    for gi, h in enumerate(hash_nums):
        cx = gx + (gi + 0.5) * group_w
        _text_centered(ctx, str(h), cx, gy + gh + 20, size=13, bold=True)

        group_top_y = gy + gh
        enet_cx = cx + bar_w + gap
        for mi, (mode, rgb, hatch) in enumerate(modes):
            val = data[mode][h][metric_key]
            err = data[mode][h][err_key]
            bx = cx + (mi - 1) * (bar_w + gap) - bar_w / 2.0
            bh = (val / ymax) * gh
            by = gy + gh - bh
            _draw_hatched_bar_cairo(ctx, bx, by, bar_w, bh, rgb, hatch)

            # Error bar
            if err > 0:
                eh = (err / ymax) * gh
                ex = bx + bar_w / 2.0
                ctx.save()
                ctx.set_source_rgb(0.15, 0.15, 0.15)
                ctx.set_line_width(1.5)
                ctx.move_to(ex, by - eh)
                ctx.line_to(ex, by + eh)
                ctx.move_to(ex - 4, by - eh)
                ctx.line_to(ex + 4, by - eh)
                ctx.move_to(ex - 4, by + eh)
                ctx.line_to(ex + 4, by + eh)
                ctx.stroke()
                ctx.restore()
                label_y = by - eh - 10
            else:
                label_y = by - 10

            _text_centered(ctx, f"{val:.1f}", bx + bar_w / 2.0, label_y, size=10.5, color=(0.15, 0.15, 0.15))
            if label_y < group_top_y:
                group_top_y = label_y

        if show_speedup:
            ebpf_v = data["eBPF"][h][metric_key]
            enet_v = data["eNetSTL"][h][metric_key]
            if ebpf_v > 0:
                gain = (enet_v - ebpf_v) / ebpf_v * 100.0
                _text_centered(
                    ctx,
                    f"+{gain:.1f}%",
                    enet_cx,
                    max(gy + 16, group_top_y - 17),
                    size=11.0,
                    bold=True,
                    color=(0.72, 0.36, 0.0),
                )

    # Legend (top center-right inside plot)
    leg_w, leg_h = 264, 28
    lx = gx + gw - leg_w - 6
    ly = gy + 4
    ctx.save()
    ctx.rectangle(lx, ly, leg_w, leg_h)
    ctx.set_source_rgba(1.0, 1.0, 1.0, 0.92)
    ctx.fill_preserve()
    ctx.set_source_rgb(0.75, 0.75, 0.75)
    ctx.set_line_width(1.0)
    ctx.stroke()
    ctx.restore()

    cur_x = lx + 10
    for mode, rgb, hatch in modes:
        _draw_hatched_bar_cairo(ctx, cur_x, ly + 7, 20, 14, rgb, hatch)
        ctx.save()
        ctx.select_font_face("DejaVu Sans", cairo.FONT_SLANT_NORMAL, cairo.FONT_WEIGHT_NORMAL)
        ctx.set_font_size(12)
        ctx.set_source_rgb(0.15, 0.15, 0.15)
        ctx.move_to(cur_x + 25, ly + 18.5)
        ctx.show_text(mode)
        ext = ctx.text_extents(mode)
        cur_x += 36 + ext.width
        ctx.restore()


def render_cairo(hash_nums, data, out_dir):
    import cairo

    # 1. Throughput only (cf. Fig. 3e)
    W, H = 840, 500
    surf = cairo.ImageSurface(cairo.FORMAT_ARGB32, W, H)
    ctx = cairo.Context(surf)
    ctx.set_source_rgb(1, 1, 1)
    ctx.paint()
    _draw_panel_cairo(
        ctx, 10, 10, W - 20, H - 20, hash_nums, data,
        "mean_mpps", "std_mpps",
        "Throughput (Mpps)",
        "Count-min Sketch Throughput (QEMU/KVM, BPF_PROG_TEST_RUN)",
        show_speedup=True,
    )
    tp_path = os.path.join(out_dir, "exp5_throughput.png")
    surf.write_to_png(tp_path)

    # 2. Processing time only (cf. Fig. 5)
    surf = cairo.ImageSurface(cairo.FORMAT_ARGB32, W, H)
    ctx = cairo.Context(surf)
    ctx.set_source_rgb(1, 1, 1)
    ctx.paint()
    _draw_panel_cairo(
        ctx, 10, 10, W - 20, H - 20, hash_nums, data,
        "mean_ns", "std_ns",
        "Avg Processing Time (ns/pkt)",
        "Count-min Sketch Per-Packet Processing Time (QEMU/KVM)",
        show_speedup=False,
    )
    lat_path = os.path.join(out_dir, "exp5_processing_time.png")
    surf.write_to_png(lat_path)

    # 3. Combined 2-panel figure
    CW, CH = 1520, 540
    surf = cairo.ImageSurface(cairo.FORMAT_ARGB32, CW, CH)
    ctx = cairo.Context(surf)
    ctx.set_source_rgb(1, 1, 1)
    ctx.paint()
    _text_centered(
        ctx,
        "eNetSTL exp5 Reproduction in QEMU/KVM (Linux 6.6, Ryzen 7 5800H -cpu host, 2M pkts x 5 trials)",
        CW / 2.0,
        24,
        size=16.5,
        bold=True,
        color=(0.1, 0.1, 0.1),
    )
    _draw_panel_cairo(
        ctx, 10, 44, CW / 2.0 - 15, CH - 52, hash_nums, data,
        "mean_mpps", "std_mpps",
        "Throughput (Mpps)",
        "(a) Throughput vs. Number of Hashes (cf. Fig. 3e)",
        show_speedup=True,
    )
    _draw_panel_cairo(
        ctx, CW / 2.0 + 5, 44, CW / 2.0 - 15, CH - 52, hash_nums, data,
        "mean_ns", "std_ns",
        "Avg Processing Time (ns/pkt)",
        "(b) Per-Packet Processing Time (cf. Fig. 5)",
        show_speedup=False,
    )
    comb_path = os.path.join(out_dir, "exp5_comparison.png")
    surf.write_to_png(comb_path)

    print("Generated charts (pycairo backend):")
    print(" ", tp_path)
    print(" ", lat_path)
    print(" ", comb_path)


def main():
    script_dir = os.path.dirname(os.path.abspath(__file__))
    csv_path = sys.argv[1] if len(sys.argv) >= 2 else os.path.join(script_dir, "results", "exp5_results_std.csv")
    out_dir = sys.argv[2] if len(sys.argv) >= 3 else os.path.dirname(csv_path)
    os.makedirs(out_dir, exist_ok=True)

    hash_nums, data = load_results(csv_path)
    render_cairo(hash_nums, data, out_dir)


if __name__ == "__main__":
    main()
