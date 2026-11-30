#!/bin/bash
# Universal eNetSTL benchmark runner driven by configs/*.conf
#
# Usage (inside QEMU Guest VM):
#   sudo ./run_bench.sh <config_file> [enetstl_dir=/mnt/enetstl] [repeat=2000000] [trials=5] [live=0|1] [cpu=1]
#
# Example:
#   sudo ./run_bench.sh configs/exp5_countmin.conf /mnt/enetstl 2000000 5 0

set -e

if [ $# -lt 1 ]; then
    echo "Usage: $0 <config_file> [enetstl_dir=/mnt/enetstl] [repeat=2000000] [trials=5] [live=0|1] [cpu=1]"
    echo "Available configs:"
    ls "$(dirname "$0")/configs/"*.conf 2>/dev/null || true
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONF_FILE="$1"
ENETSTL_DIR="${2:-/mnt/enetstl}"
REPEAT="${3:-2000000}"
TRIALS="${4:-5}"
LIVE="${5:-0}"
PIN_CPU="${6:-1}"

if [ ! -f "$CONF_FILE" ]; then
    echo "[ERROR] Config file not found: $CONF_FILE" >&2
    exit 1
fi

# Load experiment config (EXP_NAME, EXP_TITLE, X_LABEL, CASES)
# shellcheck source=/dev/null
source "$CONF_FILE"

BENCH="$SCRIPT_DIR/bin/bench_xdp"
if [ ! -x "$BENCH" ]; then
    BENCH="$ENETSTL_DIR/bin/bench_xdp"
fi
if [ ! -x "$BENCH" ]; then
    echo "[ERROR] bench_xdp binary not found in $SCRIPT_DIR/bin or $ENETSTL_DIR/bin" >&2
    echo "        Please compile it first using build_bench.sh." >&2
    exit 1
fi

OBJS_DIR="$ENETSTL_DIR/install/bpf_kern_objs"
LKMS_DIR="$ENETSTL_DIR/src/LKMs"

MODE_TAG="std"
[ "$LIVE" = "1" ] && MODE_TAG="live"

OUT_DIR="$SCRIPT_DIR/results"
mkdir -p "$OUT_DIR"
CSV_FILE="$OUT_DIR/${EXP_NAME}_${MODE_TAG}.csv"
RAW_LOG="$OUT_DIR/${EXP_NAME}_${MODE_TAG}.log"

LOADED_MOD=""

unload_mod() {
    local mod="$1"
    [ -z "$mod" ] || [ "$mod" = "-" ] && return 0
    for _ in $(seq 1 40); do
        if ! lsmod | awk '{print $1}' | grep -qx "$mod"; then
            return 0
        fi
        rmmod "$mod" 2>/dev/null && return 0
        sleep 0.2
    done
    echo "[ERROR] Failed to unload module '$mod' (still in use)" >&2
    return 1
}

cleanup() {
    if [ -n "$LOADED_MOD" ]; then
        unload_mod "$LOADED_MOD" || true
        LOADED_MOD=""
    fi
}
trap cleanup EXIT

# Pre-clean all modules referenced in this config
for entry in "${CASES[@]}"; do
    IFS='|' read -r _x _mode _obj _ko _mod _prog <<< "$entry"
    if [ -n "$_mod" ] && [ "$_mod" != "-" ]; then
        unload_mod "$_mod" || true
    fi
done

echo "x_val,mode,obj_path,bench_mode,mean_ns,std_ns,mean_mpps,std_mpps,retval" > "$CSV_FILE"
: > "$RAW_LOG"

{
    echo "============================================================"
    echo " Experiment : $EXP_TITLE ($EXP_NAME)"
    echo " X-Axis     : $X_LABEL"
    echo " Config     : $CONF_FILE"
    echo " Parameters : repeat=$REPEAT, trials=$TRIALS, mode=$MODE_TAG, cpu=$PIN_CPU"
    echo " Kernel     : $(uname -r) | Date: $(date -Iseconds)"
    echo "============================================================"
    echo ""
} | tee -a "$RAW_LOG"

TOTAL=${#CASES[@]}
IDX=0

for entry in "${CASES[@]}"; do
    IDX=$((IDX + 1))
    IFS='|' read -r x_val mode obj_rel ko_rel mod_name prog_name <<< "$entry"
    prog_name="${prog_name:-xdp_main}"

    obj_path="$OBJS_DIR/$obj_rel"
    if [ ! -f "$obj_path" ]; then
        echo "[ERROR] BPF object not found: $obj_path" | tee -a "$RAW_LOG" >&2
        exit 1
    fi

    echo "[$IDX/$TOTAL] x=$x_val | mode=$mode | obj=$obj_rel | lkm=$ko_rel" | tee -a "$RAW_LOG"

    if [ -n "$ko_rel" ] && [ "$ko_rel" != "-" ]; then
        ko_path="$LKMS_DIR/$ko_rel"
        if [ ! -f "$ko_path" ]; then
            echo "[ERROR] LKM file not found: $ko_path" | tee -a "$RAW_LOG" >&2
            exit 1
        fi
        insmod "$ko_path"
        LOADED_MOD="$mod_name"
    fi

    out=$(taskset -c "$PIN_CPU" "$BENCH" "$obj_path" "$REPEAT" "$TRIALS" "$LIVE" "$prog_name" 2>&1)
    echo "$out" | tee -a "$RAW_LOG"

    if [ -n "$LOADED_MOD" ]; then
        unload_mod "$LOADED_MOD"
        LOADED_MOD=""
    fi

    summary_line=$(echo "$out" | grep "^SUMMARY," | tail -n 1)
    if [ -n "$summary_line" ]; then
        echo "${x_val},${mode},${summary_line#SUMMARY,}" >> "$CSV_FILE"
    else
        echo "[WARN] Missing SUMMARY line for x=$x_val mode=$mode" | tee -a "$RAW_LOG" >&2
    fi
done

echo ""
echo "============================================================"
echo " Benchmark finished!"
echo " CSV saved to : $CSV_FILE"
echo " Raw log      : $RAW_LOG"
echo " Plot command (on Host):"
echo "   python3 plot_bench.py \"$CSV_FILE\" --config \"$CONF_FILE\""
echo "============================================================"
