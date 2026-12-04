#!/bin/bash
# 在 GCP VM 上執行（10～40 號腳本完成後）：開 Guest → 單元測試與 W=32/64 載入檢查
# → 跑 LRU 三模式與消融 → 關 Guest → 收集 CSV 並畫圖到 ~/work/final_results
# 微基準與 exp5 可用 gcp/61_guest_reduce_only.sh 的內容在 Guest 內執行。
# 背景執行： tmux new -d -s fin 'bash ~/work/reduce_simd/gcp/finish_all.sh'; tail -f ~/work/finish.log
W=$HOME/work; LOG=$W/finish.log
exec > >(tee $LOG) 2>&1
sudo apt-get install -y python3-cairo sshpass >/dev/null 2>&1
echo "== [$(date +%T)] boot guest =="
sudo qemu-system-x86_64 --enable-kvm -cpu host -m 4G -smp 4 \
  -kernel $W/eNetSTL/linux/arch/x86/boot/bzImage \
  -append "root=/dev/vda1 rw console=ttyS0 nokaslr systemd.mask=snapd.service systemd.mask=snapd.socket systemd.mask=snapd.seeded.service" \
  -drive file=$W/rootfs.qcow2,format=qcow2,if=virtio -drive file=$W/seed.iso,format=raw,if=virtio \
  -virtfs local,path=$W/eNetSTL,mount_tag=enetstl,security_model=mapped-xattr \
  -virtfs local,path=$W/bench_suite,mount_tag=bench_suite,security_model=mapped-xattr \
  -virtfs local,path=$W/reduce_simd,mount_tag=reduce_simd,security_model=mapped-xattr \
  -netdev user,id=net0,hostfwd=tcp::2222-:22 -device virtio-net-pci,netdev=net0 \
  -display none -monitor none -serial file:$W/guest_console.log -daemonize
SSH="sshpass -p ubuntu ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -p 2222 ubuntu@localhost"
for i in $(seq 1 60); do $SSH true 2>/dev/null && break; sleep 5; done
$SSH 'sudo bash -s' <<'EOS'
for t in enetstl bench_suite reduce_simd; do mkdir -p /mnt/$t; mountpoint -q /mnt/$t || mount -t 9p -o trans=virtio $t /mnt/$t; done
O=/mnt/enetstl/install/bpf_kern_objs; B=/mnt/bench_suite/bin/bench_xdp; R=/mnt/reduce_simd/configs
insmod /mnt/enetstl/src/LKMs/eNetSTL/eNetSTL.ko
echo "######## unit test ########"
$B $O/test_reduce_simd.o 1 1 0 2>&1 | grep -E "Trial|retval|ERROR" | tail -n 5
for w in 32 64; do
  echo "######## W=$w ########"
  $B $O/enetstl_lru.o 1000 1 0 xdp_lru_$w 2>&1 | grep -vE "^[0-9]+: |^; " | tail -n 20
done
sleep 1; rmmod eNetSTL
for c in exp_lru exp_lru_ablation; do
  echo "== $c =="
  /mnt/bench_suite/run_bench.sh $R/$c.conf /mnt/enetstl 2000000 5 0 2>&1 | grep -E '^\[|SUMMARY|ERROR' | tail -n 40
done
EOS
$SSH 'sudo poweroff' 2>/dev/null; sleep 15; sudo pkill -f qemu-system-x86_64
echo "== [$(date +%T)] collect + plot =="
rm -rf $W/final_results; sudo cp -r $W/bench_suite/results $W/final_results; sudo chown -R $USER $W/final_results
cd $W
for c in micro_reduce_min exp_lru exp_lru_ablation; do
  python3 bench_suite/plot_bench.py final_results/${c}_std.csv --config reduce_simd/configs/$c.conf --outdir final_results >/dev/null 2>&1
done
python3 bench_suite/plot_bench.py final_results/exp5_countmin_std.csv --config bench_suite/configs/exp5_countmin.conf --outdir final_results >/dev/null 2>&1
ls final_results
for f in final_results/*.csv; do echo "## $f"; cat $f; done
echo "== ALL DONE =="
