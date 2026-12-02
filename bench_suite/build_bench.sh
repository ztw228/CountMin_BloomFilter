#!/bin/bash
# Helper script to compile bench_xdp (and optionally eBPF + LKM targets)
# inside the Docker build container (enetstl-dev:v1 or chonepieceyb/enetstl:v0.1).
#
# Usage (inside Docker container):
#   ./build_bench.sh [enetstl_root=/root/enetstl] [exp_folder ...]
#
# Examples:
#   ./build_bench.sh /root/enetstl                # Compile bench_xdp only
#   ./build_bench.sh /root/enetstl exp5           # Compile bench_xdp + exp5 eBPF & LKM
#   ./build_bench.sh /root/enetstl exp4 exp5 exp8 # Compile bench_xdp + exp4/5/8

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENETSTL_ROOT="${1:-/root/enetstl}"
shift || true
EXP_LIST=("$@")

LINUX_DIR="$ENETSTL_ROOT/linux"
mkdir -p "$SCRIPT_DIR/bin" "$ENETSTL_ROOT/bin"

echo "[1] Compiling universal bench_xdp..."
clang-15 -O2 \
  -I"$LINUX_DIR/tools/lib" \
  -I"$LINUX_DIR/tools/include/uapi" \
  "$SCRIPT_DIR/bench_xdp.c" \
  "$LINUX_DIR/tools/lib/bpf/libbpf.a" \
  /usr/lib/x86_64-linux-gnu/libelf.a \
  /usr/lib/x86_64-linux-gnu/libz.a \
  -lm -o "$SCRIPT_DIR/bin/bench_xdp"

cp "$SCRIPT_DIR/bin/bench_xdp" "$ENETSTL_ROOT/bin/bench_xdp"
echo "    -> $SCRIPT_DIR/bin/bench_xdp (ready)"

if [ ${#EXP_LIST[@]} -eq 0 ]; then
    echo "Done! (No experiment folders specified; skipped eBPF/LKM rebuild.)"
    exit 0
fi

# Ensure llvm-14 unversioned symlinks exist for Kbuild LLVM=1
for t in llvm-ar llvm-nm llvm-strip llvm-objdump llvm-readelf; do
    [ -e /usr/bin/$t ] || ln -s /usr/bin/${t}-14 /usr/bin/$t
done

echo "[2] Setting CMake whitelist for: ${EXP_LIST[*]}"
mkdir -p "$ENETSTL_ROOT/cmake"
printf "%s\n" "${EXP_LIST[@]}" > "$ENETSTL_ROOT/cmake/bpf_whitelist.txt"
printf "%s\n" "${EXP_LIST[@]}" > "$ENETSTL_ROOT/cmake/c_whitelist.txt"
# Force CMake reconfigure so updated whitelist is always picked up
rm -f "$ENETSTL_ROOT/build/CMakeCache.txt"

echo "[3] Building eBPF .o objects..."
(cd "$ENETSTL_ROOT" && ./build.sh -DLOG_LEVEL=0 -DUSE_STATIC=ON)

echo "[4] Building eNetSTL.ko (if missing)..."
if [ ! -f "$ENETSTL_ROOT/src/LKMs/eNetSTL/eNetSTL.ko" ]; then
    export PATH="/root/.cargo/bin:$PATH"
    (cd "$ENETSTL_ROOT/src/LKMs/eNetSTL" && \
        make -C "$LINUX_DIR" M="$PWD" LLVM=1 \
             KCFLAGS="-Wno-error" KRUSTFLAGS="-A warnings" modules)
fi

echo "[5] Building experiment LKMs..."
for exp in "${EXP_LIST[@]}"; do
    lkm_dir="$ENETSTL_ROOT/src/LKMs/$exp"
    if [ -d "$lkm_dir" ] && [ -f "$lkm_dir/Makefile" ]; then
        echo "    -> Building LKM in $lkm_dir"
        # Experiment LKMs use custom map (no kfunc BTF required); skip module BTF
        # to avoid pahole DW_ATE_unsigned_256 issues on AVX2 modules.
        (cd "$lkm_dir" && \
            make -C "$LINUX_DIR" M="$PWD" LLVM=1 \
                 KCFLAGS="-Wno-error" CONFIG_DEBUG_INFO_BTF_MODULES= modules)
    fi
    if [ "$exp" = "exp1-2" ] && [ ! -f "$ENETSTL_ROOT/src/LKMs/bpf_ptr_structure_lib/bpf_ptr_structure_lib.ko" ]; then
        echo "    -> Building bpf_ptr_structure_lib.ko (with BTF for kfuncs)"
        (cd "$ENETSTL_ROOT/src/LKMs/bpf_ptr_structure_lib" && \
            make -C "$LINUX_DIR" M="$PWD" LLVM=1 KCFLAGS="-Wno-error" modules)
    fi
done

echo "All requested targets built successfully!"
