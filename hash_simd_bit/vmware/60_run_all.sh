#!/bin/bash
# [VMware Guest, 6.6] unit test + all benchmarks; results -> hash_simd_bit/results/<tag>/
# Usage: sudo bash 60_run_all.sh [tag=round1] [repeat=2000000] [trials=5]
#        sudo CONFS="a.conf b.conf" bash 60_run_all.sh ...   (only some experiments)
set -euo pipefail
TAG="${1:-round1}"
REPEAT="${2:-2000000}"
TRIALS="${3:-5}"
W=/home/ubuntu/work
R=$W/CountMin_BloomFilter
B=$R/bench_suite
H=$R/hash_simd_bit
E=$W/eNetSTL
O=$E/install/bpf_kern_objs
OUT=$H/results/$TAG
mkdir -p "$OUT"

grep -q avx2 /proc/cpuinfo || { echo "[ERROR] no AVX2 in guest"; exit 1; }
{
  echo "date: $(date -Iseconds)"; uname -a
  lscpu | grep -E 'Model name|^CPU\(s\)|Thread|MHz|Hypervisor|L1d|L2|L3'
  free -g | head -2
  echo "cmdline: $(cat /proc/cmdline)"
} > "$OUT/env.txt"

echo "== 1. hash_simd_bit unit test (expect retval=2 [XDP_PASS]) =="
lsmod | grep -q '^eNetSTL ' || insmod $E/src/LKMs/eNetSTL/eNetSTL.ko
echo > /sys/kernel/debug/tracing/trace 2>/dev/null || true
$B/bin/bench_xdp $O/test_hash_simd_bit.o 1 1 0 xdp_test_hsb | tee "$OUT/unit_test.log"
grep -h 'hash_simd_bit test' /sys/kernel/debug/tracing/trace 2>/dev/null | tail -3 | tee -a "$OUT/unit_test.log" || true
echo "== 2. noop floor =="
taskset -c 1 $B/bin/bench_xdp $O/ebpf_bf.o "$REPEAT" "$TRIALS" 0 ebpf_bf_ins_k2_s16 > /dev/null # warm CPU
sleep 1; rmmod eNetSTL

CONFS="${CONFS:-$B/configs/exp5_countmin.conf $H/configs/exp5_countmin_fix.conf
  $H/configs/exp_bloom_ins.conf $H/configs/exp_bloom_hit.conf $H/configs/exp_bloom_miss.conf
  $H/configs/exp_bloom_msweep_ins.conf $H/configs/exp_bloom_msweep_hit.conf $H/configs/exp_bloom_msweep_miss.conf
  $H/configs/exp_bloom_testvariant_hit.conf $H/configs/exp_bloom_testvariant_miss.conf}"
for conf in $CONFS; do
  name=$(basename "$conf" .conf)
  echo "== $name =="
  bash $B/run_bench.sh "$conf" "$E" "$REPEAT" "$TRIALS" 0 1
  cp $B/results/${name}_std.csv $B/results/${name}_std.log "$OUT/" 2>/dev/null || \
  cp $B/results/*"$(grep -m1 EXP_NAME "$conf" | cut -d'"' -f2)"_std.* "$OUT/"
done
chown -R ubuntu:ubuntu "$OUT" $B/results
echo "RUN_DONE $TAG"
