#!/bin/bash
# 在你的 Mac 上執行：建立 GCP VM，並把整個 CountMin_BloomFilter-main 資料夾傳上去。
# 前置：已安裝 gcloud 並登入（gcloud auth login; gcloud config set project <你的專案ID>）
set -euo pipefail

VM=${VM:-enetstl-vm}
ZONE=${ZONE:-asia-east1-b}            # 台灣機房
SRC_DIR=${SRC_DIR:-$HOME/Downloads/CountMin_BloomFilter-main}

# n2 = Intel（GCP 只有 Intel 機型支援巢狀虛擬化）；8 vCPU 讓編 kernel 快一點
gcloud compute instances create "$VM" \
  --zone="$ZONE" \
  --machine-type=n2-standard-8 \
  --enable-nested-virtualization \
  --image-family=ubuntu-2404-lts-amd64 \
  --image-project=ubuntu-os-cloud \
  --boot-disk-size=100GB \
  --boot-disk-type=pd-ssd \
  --provisioning-model=SPOT \
  --instance-termination-action=STOP

echo "等 VM 開機 ..."; sleep 40
gcloud compute ssh "$VM" --zone="$ZONE" --command="mkdir -p ~/work"
gcloud compute scp --recurse --zone="$ZONE" "$SRC_DIR"/* "$VM":~/work/

echo ""
echo "完成！登入： gcloud compute ssh $VM --zone=$ZONE"
echo "接著在 VM 裡： cd ~/work/reduce_simd/gcp && bash 10_host_setup.sh"
echo "不用時記得關機： gcloud compute instances stop $VM --zone=$ZONE"
