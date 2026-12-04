#!/bin/bash
# 在 GCP VM 上執行：套用 reduce_simd，編 eNetSTL.ko、bench_xdp、要跑的實驗
# 先編 exp5（Count-min Sketch）用來確認環境跟老哥一致，再編自己的 test_reduce_simd / exp_lru
set -euo pipefail
WORK=$HOME/work

bash "$WORK/reduce_simd/apply.sh" "$WORK/eNetSTL"

sudo docker run --rm \
  -v "$WORK/eNetSTL":/root/enetstl \
  -v "$WORK/bench_suite":/root/bench_suite \
  enetstl-dev:v1 /bin/bash -c '
    set -e
    export PATH="/root/.cargo/bin:$PATH"
    cd /root/enetstl/src/LKMs/eNetSTL && \
      make -C /root/enetstl/linux M=$PWD LLVM=1 KCFLAGS="-Wno-error" KRUSTFLAGS="-A warnings" modules
    /root/bench_suite/build_bench.sh /root/enetstl exp5 test_reduce_simd exp_lru
  '
echo "完成！接著執行： bash 50_start_guest.sh"
