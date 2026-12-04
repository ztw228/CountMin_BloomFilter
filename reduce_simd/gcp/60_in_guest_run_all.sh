#!/bin/bash
# 在 QEMU Guest 裡執行（登入 ubuntu/ubuntu 後）：
#   sudo mkdir -p /mnt/reduce_simd && sudo mount -t 9p -o trans=virtio reduce_simd /mnt/reduce_simd
#   sudo bash /mnt/reduce_simd/gcp/60_in_guest_run_all.sh
set -euo pipefail
for t in enetstl bench_suite reduce_simd; do
  mkdir -p /mnt/$t
  mountpoint -q /mnt/$t || mount -t 9p -o trans=virtio $t /mnt/$t
done
grep -q avx2 /proc/cpuinfo || { echo "[ERROR] Guest 看不到 AVX2（QEMU 要用 -cpu host）"; exit 1; }
B=/mnt/bench_suite
O=/mnt/enetstl/install/bpf_kern_objs

echo "== 0. 環境一致性檢查：Count-min Sketch（數據趨勢應與老哥的 exp5 相符）=="
$B/run_bench.sh $B/configs/exp5_countmin.conf /mnt/enetstl 2000000 5 0

echo "== 1. reduce_simd 單元測試（成功：retval=2 [XDP_PASS]）=="
insmod /mnt/enetstl/src/LKMs/eNetSTL/eNetSTL.ko
$B/bin/bench_xdp $O/test_reduce_simd.o 1 1 0
echo "== 2. 底噪 =="
taskset -c 1 $B/bin/bench_xdp $O/micro_reduce_ebpf.o 2000000 5 0 xdp_baseline_noop
sleep 1; rmmod eNetSTL

echo "== 3. 微基準 / LRU / 消融 =="
$B/run_bench.sh /mnt/reduce_simd/configs/micro_reduce_min.conf  /mnt/enetstl 2000000 5 0
$B/run_bench.sh /mnt/reduce_simd/configs/exp_lru.conf           /mnt/enetstl 2000000 5 0
$B/run_bench.sh /mnt/reduce_simd/configs/exp_lru_ablation.conf  /mnt/enetstl 2000000 5 0

echo "完成！CSV 與 log 在 bench_suite/results/，回到 host 用 plot_bench.py 畫圖"
