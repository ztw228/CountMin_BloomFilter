#!/bin/bash
# VM 內執行：安裝 Docker、建 enetstl-dev:v1、取得 eNetSTL 與 Linux 6.6
set -euxo pipefail
W=$HOME/work
mkdir -p $W && cd $W
sudo apt-get update
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y docker.io git wget xz-utils build-essential \
     python3-pip python3-matplotlib python3-pandas linux-tools-common
sudo usermod -aG docker ubuntu || true
sudo docker pull chonepieceyb/enetstl:v0.1
sudo docker build --network=host -t enetstl-dev:v1 -f $W/CountMin_BloomFilter/reduce_simd/gcp/Dockerfile.dev $W/CountMin_BloomFilter/reduce_simd/gcp
if [ ! -d eNetSTL ]; then
  git clone https://github.com/chonepieceyb/eNetSTL.git
  git -C eNetSTL checkout 139966474df3e11b2b03fe3f98f3649fa6d27a48
fi
if [ ! -d eNetSTL/linux ]; then
  wget -q https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.6.tar.xz
  tar xf linux-6.6.tar.xz && mv linux-6.6 eNetSTL/linux && rm linux-6.6.tar.xz
  for p in eNetSTL/patches/*.patch; do echo "apply $p"; patch -d eNetSTL/linux -p1 < "$p"; done
fi
echo SETUP_DONE
