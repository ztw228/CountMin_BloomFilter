#!/bin/bash
# 在 GCP VM 上執行：用老哥 README 的同一組參數啟動 QEMU/KVM Guest（-cpu host 透傳 AVX2）
# 離開 QEMU：Ctrl-a 再按 x
set -euo pipefail
W=$HOME/work
sudo qemu-system-x86_64 \
  --enable-kvm -cpu host -m 4G -smp 4 \
  -kernel $W/eNetSTL/linux/arch/x86/boot/bzImage \
  -append "root=/dev/vda1 rw console=ttyS0 nokaslr" \
  -drive file=$W/rootfs.qcow2,format=qcow2,if=virtio \
  -drive file=$W/seed.iso,format=raw,if=virtio \
  -virtfs local,path=$W/eNetSTL,mount_tag=enetstl,security_model=mapped-xattr \
  -virtfs local,path=$W/bench_suite,mount_tag=bench_suite,security_model=mapped-xattr \
  -virtfs local,path=$W/reduce_simd,mount_tag=reduce_simd,security_model=mapped-xattr \
  -netdev user,id=net0,hostfwd=tcp::2222-:22 \
  -device virtio-net-pci,netdev=net0 \
  -nographic
