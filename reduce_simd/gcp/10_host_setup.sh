#!/bin/bash
# 在 GCP VM（L1 host）上執行：安裝套件、確認 KVM 與 AVX2、準備編譯容器 enetstl-dev:v1
set -euo pipefail
cd "$(dirname "$0")"

sudo apt-get update
sudo apt-get install -y docker.io qemu-system-x86 qemu-utils cloud-image-utils git wget xz-utils
sudo usermod -aG docker,kvm "$USER" || true

echo "== 檢查 =="
[ -e /dev/kvm ] && echo "  /dev/kvm OK" || { echo "  [ERROR] 沒有 /dev/kvm：建立 VM 時沒開 --enable-nested-virtualization？"; exit 1; }
n=$(grep -c avx2 /proc/cpuinfo || true)
[ "$n" -gt 0 ] && echo "  AVX2 OK ($n cores)" || { echo "  [ERROR] CPU 沒有 AVX2"; exit 1; }

echo "== 下載作者的編譯映像，並加上編 kernel 需要的工具，命名為 enetstl-dev:v1 =="
sudo docker pull chonepieceyb/enetstl:v0.1
sudo docker build --network=host -t enetstl-dev:v1 -f Dockerfile.dev .

echo ""
echo "完成！接著執行： bash 20_build_kernel.sh"
