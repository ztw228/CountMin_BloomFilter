#!/bin/bash
set -e

BASE_DIR="${1:-/mnt/enetstl}"
REPEAT="${2:-2000000}"
TRIALS="${3:-5}"
LIVE="${4:-0}"

BENCH="$BASE_DIR/bin/bench_xdp"
OBJS="$BASE_DIR/install/bpf_kern_objs"
ENETSTL_KO="$BASE_DIR/src/LKMs/eNetSTL/eNetSTL.ko"
EXP5_DIR="$BASE_DIR/src/LKMs/exp5"

MODE_TAG="std"
[ "$LIVE" = "1" ] && MODE_TAG="live"

OUT_DIR="$BASE_DIR/results"
mkdir -p "$OUT_DIR"
CSV_FILE="$OUT_DIR/exp5_results_${MODE_TAG}.csv"
RAW_LOG="$OUT_DIR/exp5_raw_${MODE_TAG}.log"

unload_mod() {
    local mod="$1"
    for _ in $(seq 1 30); do
        if ! lsmod | awk '{print $1}' | grep -qx "$mod"; then
            return 0
        fi
        rmmod "$mod" 2>/dev/null && return 0
        sleep 0.2
    done
    echo "[ERROR] Failed to unload module $mod" >&2
    return 1
}

cleanup() {
    unload_mod eNetSTL || true
    for h in 2 4 6 8; do
        unload_mod "sk_cm_${h}" || true
    done
}
trap cleanup EXIT
cleanup

echo "hash_num,mode,obj_path,bench_mode,mean_ns,std_ns,mean_mpps,std_mpps,retval" > "$CSV_FILE"
: > "$RAW_LOG"

run_case() {
    local h="$1"
    local mode="$2"
    local obj="$3"
    local out
    out=$(taskset -c 1 "$BENCH" "$obj" "$REPEAT" "$TRIALS" "$LIVE" 2>&1)
    echo "$out" | tee -a "$RAW_LOG"
    local summary_line
    summary_line=$(echo "$out" | grep "^SUMMARY," | tail -n 1)
    if [ -n "$summary_line" ]; then
        # SUMMARY,<obj>,<std|live>,<mean_ns>,<std_ns>,<mean_mpps>,<std_mpps>,<retval>
        echo "${h},${mode},${summary_line#SUMMARY,}" >> "$CSV_FILE"
    fi
}

{
    echo "============================================================"
    echo " eNetSTL exp5 (Count-min Sketch) Benchmark"
    echo " repeat=$REPEAT, trials=$TRIALS, live_mode=$LIVE ($MODE_TAG)"
    echo " Kernel: $(uname -r) | Date: $(date -Iseconds)"
    echo "============================================================"
    echo ""
} | tee -a "$RAW_LOG"

for h in 2 4 6 8; do
    echo "#################### HASHFN_N = $h ####################" | tee -a "$RAW_LOG"

    echo "[1/3] Mode: pure eBPF (ebpf_sk_cm_${h})" | tee -a "$RAW_LOG"
    run_case "$h" "eBPF" "$OBJS/ebpf_sk_cm_${h}.o"

    echo "[2/3] Mode: eNetSTL (enetstl_sk_cm_${h} + eNetSTL.ko)" | tee -a "$RAW_LOG"
    insmod "$ENETSTL_KO"
    run_case "$h" "eNetSTL" "$OBJS/enetstl_sk_cm_${h}.o"
    unload_mod eNetSTL

    echo "[3/3] Mode: Kernel/LKM (lkm_sk_cm + sk_cm_${h}.ko)" | tee -a "$RAW_LOG"
    insmod "$EXP5_DIR/sk_cm_${h}.ko"
    run_case "$h" "Kernel" "$OBJS/lkm_sk_cm.o"
    unload_mod "sk_cm_${h}"
done

echo ""
echo "All exp5 benchmarks finished!"
echo "CSV saved to: $CSV_FILE"
echo "Raw log saved to: $RAW_LOG"
