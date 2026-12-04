#!/bin/bash
# 在 GCP VM 上執行：下載 eNetSTL（commit 1399664）與 Linux 6.6，套作者 3 個 patch，
# 在 enetstl-dev:v1 容器內編 kernel（約 30～60 分鐘）、libbpf.a 與 vmlinux.h
set -euo pipefail
WORK=$HOME/work
cd "$WORK"

if [ ! -d eNetSTL ]; then
  git clone https://github.com/chonepieceyb/eNetSTL.git
  git -C eNetSTL checkout 1399664
fi

if [ ! -d eNetSTL/linux ]; then
  wget -q --show-progress https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.6.tar.xz
  tar xf linux-6.6.tar.xz && mv linux-6.6 eNetSTL/linux && rm linux-6.6.tar.xz
  for p in eNetSTL/patches/*.patch; do echo "apply $p"; patch -d eNetSTL/linux -p1 < "$p"; done
fi

sudo docker run --rm -v "$WORK/eNetSTL":/root/enetstl -w /root/enetstl/linux enetstl-dev:v1 /bin/bash -c '
set -euo pipefail
export PATH=/root/.cargo/bin:$PATH
rustup override set 1.71.1
make LLVM=1 defconfig
make LLVM=1 kvm_guest.config
./scripts/config \
  -e BPF -e BPF_SYSCALL -e BPF_JIT -e BPF_CUSTOM_MAP \
  -d DEBUG_INFO_NONE -e DEBUG_INFO_DWARF_TOOLCHAIN_DEFAULT -e DEBUG_INFO_BTF -e DEBUG_INFO_BTF_MODULES \
  -d MODVERSIONS -e RUST \
  -e NET_9P -e NET_9P_VIRTIO -e 9P_FS -e 9P_FS_POSIX_ACL \
  -e VIRTIO_PCI -e VIRTIO_NET -e VIRTIO_BLK -e EXT4_FS -e ISO9660_FS -e JOLIET -e FTRACE -e BPF_EVENTS
make LLVM=1 olddefconfig
for c in RUST BPF_CUSTOM_MAP DEBUG_INFO_BTF 9P_FS; do
  grep -q "^CONFIG_$c=y" .config || { echo "[ERROR] CONFIG_$c 沒有被開啟"; make LLVM=1 rustavailable || true; exit 1; }
done
make LLVM=1 -j"$(nproc)"
make -C tools/lib/bpf -j"$(nproc)"
/usr/local/sbin/bpftool btf dump file vmlinux format c > ../src/bpf_kern/vmlinux.h
'
ls -la "$WORK/eNetSTL/linux/arch/x86/boot/bzImage" "$WORK/eNetSTL/linux/tools/lib/bpf/libbpf.a"
echo "完成！接著執行： bash 30_make_guest.sh"
