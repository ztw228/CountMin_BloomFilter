#!/bin/bash
# [VMware Guest, booted into 6.6] apply hash_simd_bit and build everything
# inside enetstl-dev:v1 (work tree mounted at the same path).
set -euo pipefail
W=$HOME/work
R=$W/CountMin_BloomFilter

# start from the pristine module.c so a changed patch always re-applies
git -C "$W/eNetSTL" checkout -- src/LKMs/eNetSTL/module.c
bash "$R/hash_simd_bit/apply.sh" "$W/eNetSTL"

sudo docker run --rm --network=host -v "$W":"$W" enetstl-dev:v1 /bin/bash -c '
    set -e
    export PATH="/root/.cargo/bin:$PATH"
    cd '"$W"'/eNetSTL/src/LKMs/eNetSTL && \
      make -C '"$W"'/eNetSTL/linux M=$PWD LLVM=1 KCFLAGS="-Wno-error" KRUSTFLAGS="-A warnings" modules
    bash '"$R"'/bench_suite/build_bench.sh '"$W"'/eNetSTL exp5 exp5fix test_hash_simd_bit exp_bloom
'
# build_bench.sh runs as root in the container: give the tree back to ubuntu
sudo chown -R ubuntu:ubuntu "$W/eNetSTL" "$R/bench_suite"
ls -la "$W/eNetSTL/install/bpf_kern_objs/" | grep -E 'bf|sk_cm|hash_simd'
ls -la "$W/eNetSTL/src/LKMs/exp_bloom/"*.ko "$W/eNetSTL/src/LKMs/exp5/"*.ko "$W/eNetSTL/src/LKMs/eNetSTL/eNetSTL.ko"
echo BUILD_DONE
