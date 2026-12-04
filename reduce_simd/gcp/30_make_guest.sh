#!/bin/bash
# 在 GCP VM 上執行：準備 Guest 磁碟（Ubuntu 22.04 Cloud Image，和老哥相同）與 cloud-init seed
# Guest 帳號 ubuntu / 密碼 ubuntu
set -euo pipefail
cd "$HOME/work"

[ -f rootfs.qcow2 ] || {
  wget -q --show-progress -O jammy.img https://cloud-images.ubuntu.com/jammy/current/jammy-server-cloudimg-amd64.img
  qemu-img convert -O qcow2 jammy.img rootfs.qcow2 && rm jammy.img
  qemu-img resize rootfs.qcow2 20G
}

cat > user-data <<'UD'
#cloud-config
password: ubuntu
chpasswd: { expire: False }
ssh_pwauth: True
UD
cloud-localds seed.iso user-data
echo "完成！接著執行： bash 40_build_enetstl.sh"
