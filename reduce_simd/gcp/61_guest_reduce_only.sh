#!/bin/bash
# 在 QEMU Guest 內以 root 執行：只跑 reduce_simd 的單元測試、微基準與 LRU（不跑 exp5）
for t in enetstl bench_suite reduce_simd; do mkdir -p /mnt/$t; mountpoint -q /mnt/$t || mount -t 9p -o trans=virtio $t /mnt/$t; done
B=/mnt/bench_suite; O=/mnt/enetstl/install/bpf_kern_objs; R=/mnt/reduce_simd/configs
echo "== CPU =="; grep -m1 "model name" /proc/cpuinfo; echo "avx2 cores: $(grep -c avx2 /proc/cpuinfo)"
echo "== 1. unit test (pass = retval=2) =="
insmod /mnt/enetstl/src/LKMs/eNetSTL/eNetSTL.ko
$B/bin/bench_xdp $O/test_reduce_simd.o 1 1 0 2>&1 | grep -vE '^[0-9]+: |^; ' | tail -n 15
echo "== 2. noop floor =="
taskset -c 1 $B/bin/bench_xdp $O/micro_reduce_ebpf.o 2000000 5 0 xdp_baseline_noop 2>&1 | grep -E 'SUMMARY|ERROR'
sleep 1; rmmod eNetSTL
for c in micro_reduce_min exp_lru exp_lru_ablation; do
  echo "== 3. $c =="
  $B/run_bench.sh $R/$c.conf /mnt/enetstl 2000000 5 0 2>&1 | grep -E '^\[|SUMMARY|ERROR|FAIL|too complex|invalid' | tail -n 60
  echo "--- $c CSV ---"; cat $B/results/${c}_std.csv 2>/dev/null
done
echo "== DONE =="
