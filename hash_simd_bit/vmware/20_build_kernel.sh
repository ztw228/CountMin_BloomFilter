#!/bin/bash
# [VMware Guest, Ubuntu 22.04, still on the stock 5.15 kernel]
# Build Linux 6.6 + the author's 3 patches inside enetstl-dev:v1 and install it
# into THIS VM as the default boot kernel.
# Differences to reduce_simd/gcp/20_build_kernel.sh (QEMU -kernel boot):
#   - VMware devices built in (vmxnet3, AHCI, pvscsi, VMCI) because the
#     kernel boots from the VM's own disk via GRUB;
#   - options needed by Docker (overlayfs, cgroups incl. CGROUP_BPF for the
#     cgroup-v2 device controller, namespaces) so the build
#     container keeps working after rebooting into 6.6;
#   - squashfs/loop so snapd does not hang the boot.
# The work tree is mounted at the SAME path inside the container, so the
# module build tree (/lib/modules/6.6.0/build) is valid on the host too.
set -euo pipefail
W=$HOME/work
cd "$W"

sudo docker run --rm -v "$W":"$W" -w "$W/eNetSTL/linux" enetstl-dev:v1 /bin/bash -c '
set -euo pipefail
export PATH=/root/.cargo/bin:$PATH
rustup override set 1.71.1
make LLVM=1 defconfig
make LLVM=1 kvm_guest.config
./scripts/config \
  -e BPF -e BPF_SYSCALL -e BPF_JIT -e BPF_CUSTOM_MAP \
  -d DEBUG_INFO_NONE -e DEBUG_INFO_DWARF_TOOLCHAIN_DEFAULT -e DEBUG_INFO_BTF -e DEBUG_INFO_BTF_MODULES \
  -d MODVERSIONS -e RUST -e IKCONFIG -e IKCONFIG_PROC \
  -e NET_9P -e NET_9P_VIRTIO -e 9P_FS -e 9P_FS_POSIX_ACL \
  -e VIRTIO_PCI -e VIRTIO_NET -e VIRTIO_BLK -e EXT4_FS -e ISO9660_FS -e JOLIET -e FTRACE -e BPF_EVENTS \
  -e ATA -e SATA_AHCI -e VMXNET3 -e VMW_PVSCSI -e FUSION -e FUSION_SPI \
  -e VMWARE_BALLOON -e VMWARE_VMCI -e VSOCKETS -e VMWARE_VMCI_VSOCKETS \
  -e SQUASHFS -e SQUASHFS_XZ -e SQUASHFS_ZSTD -e BLK_DEV_LOOP -e AUTOFS_FS -e FANOTIFY \
  -e OVERLAY_FS -e NAMESPACES -e USER_NS -e PID_NS -e NET_NS -e IPC_NS -e UTS_NS \
  -e CGROUPS -e MEMCG -e CGROUP_PIDS -e CGROUP_DEVICE -e CGROUP_FREEZER -e CPUSETS -e CGROUP_SCHED \
  -e CGROUP_BPF -e POSIX_MQUEUE -e SECCOMP -e SECCOMP_FILTER -e KEYS -e VETH -e BRIDGE \
  -e NETFILTER -e NETFILTER_ADVANCED -e NF_CONNTRACK -e NF_NAT -e NF_TABLES -e NFT_COMPAT -e NFT_NAT \
  -e NFT_MASQ -e IP_NF_IPTABLES -e IP_NF_FILTER -e IP_NF_NAT -e IP_NF_TARGET_MASQUERADE \
  -e NETFILTER_XT_MATCH_ADDRTYPE -e NETFILTER_XT_MATCH_CONNTRACK -e NETFILTER_XT_MARK -e BRIDGE_NETFILTER
make LLVM=1 olddefconfig
for c in RUST BPF_CUSTOM_MAP DEBUG_INFO_BTF VMXNET3 SATA_AHCI OVERLAY_FS CGROUP_BPF; do
  grep -q "^CONFIG_$c=y" .config || { echo "[ERROR] CONFIG_$c not enabled"; make LLVM=1 rustavailable || true; exit 1; }
done
make LLVM=1 -j"$(nproc)"
make LLVM=1 INSTALL_MOD_PATH='"$W"'/kinstall modules_install
make -C tools/lib/bpf -j"$(nproc)"
/usr/local/sbin/bpftool btf dump file vmlinux format c > ../src/bpf_kern/vmlinux.h
'

# ---- install into this VM ----
KVER=$(cat eNetSTL/linux/include/config/kernel.release)
sudo rm -rf /lib/modules/$KVER
sudo cp -a kinstall/lib/modules/$KVER /lib/modules/
sudo rm -f /lib/modules/$KVER/build /lib/modules/$KVER/source
sudo ln -s "$W/eNetSTL/linux" /lib/modules/$KVER/build
sudo cp eNetSTL/linux/arch/x86/boot/bzImage /boot/vmlinuz-$KVER
sudo cp eNetSTL/linux/System.map /boot/System.map-$KVER
sudo cp eNetSTL/linux/.config /boot/config-$KVER
sudo update-initramfs -c -k $KVER
# boot 6.6 by default; keep the 5.15 entries as fallback in the menu
sudo sed -i 's/^GRUB_DEFAULT=.*/GRUB_DEFAULT="Advanced options for Ubuntu>Ubuntu, with Linux '"$KVER"'"/' /etc/default/grub
grep -q '^GRUB_TIMEOUT_STYLE=' /etc/default/grub && sudo sed -i 's/^GRUB_TIMEOUT_STYLE=.*/GRUB_TIMEOUT_STYLE=menu/' /etc/default/grub
sudo sed -i 's/^GRUB_TIMEOUT=.*/GRUB_TIMEOUT=3/' /etc/default/grub
sudo update-grub
# docker without iptables/bridge: all our containers use --network=host
echo '{ "iptables": false, "bridge": "none" }' | sudo tee /etc/docker/daemon.json
echo "KERNEL_DONE $KVER  -> sudo reboot"
