# eNetSTL QEMU/KVM 通用基準測試套件 (`bench_suite`)

本資料夾為我們小組在 **QEMU/KVM 虛擬機環境** 下復現與延伸 **eNetSTL (EuroSys '25)** 所整理的**通用化測試框架**，可直接透過 Git 共享給所有組員，不需重複上傳龐大的 Linux 6.6 核心或編譯產物。

---

## 1. 目錄結構

```text
bench_suite/
├── README.md                       # 本使用說明
├── bench_xdp.c                     # 【通用】BPF_PROG_TEST_RUN 壓測工具（通吃所有 .o）
├── build_bench.sh                  # 【通用】容器內一鍵編譯 bench_xdp 與指定實驗的 eBPF/LKM
├── run_bench.sh                    # 【通用】VM 內實驗執行引擎（讀取 configs/*.conf）
├── plot_bench.py                   # 【通用】論文風格長條圖繪製腳本（支援 2 或 3 模式）
├── configs/                        # 各實驗設定檔（新增 NF 只需新增一份 .conf！）
│   ├── exp1_skiplist_lookup.conf   # exp1-2: NFD-HCS Skip-list (Lookup)
│   ├── exp1_skiplist_ins_del.conf  # exp1-2: NFD-HCS Skip-list (Insert/Delete)
│   ├── exp3_cuckoo_switch.conf     # exp3:   Cuckoo Switch
│   ├── exp4_nitro_sketch.conf      # exp4:   NitroSketch
│   ├── exp5_countmin.conf          # exp5:   Count-min Sketch
│   ├── exp6_carousel_tw.conf       # exp6:   Carousel Time Wheel (Rust list_buckets)
│   ├── exp7_htss.conf              # exp7:   HTSS
│   ├── exp8_eiffel_cffs.conf       # exp8:   Eiffel cFFS
│   └── template_custom_nf.conf     # 自製新 NF（如 Bloom Filter / LRU Cache）設定檔範本
└── results/                        # 輸出 CSV、原始 log 與 PNG 圖表
```

---

## 2. 為什麼這套工具可以通用？（設計原理）

1. **`bench_xdp.c` 完全通用**：
   - 不綁定特定 BPF skeleton，直接吃命令列傳入的任意 `.o` 檔路徑。
   - 自動解除 `count_map` 的 pinning、僅啟用目標 `xdp_main`（透過 `bpf_program__set_autoload(p, p == prog)` 避開 `exp6`/`exp8` 同檔內其他 `test_*` 函式干擾）、自動執行 10,000 包熱身、跑 5 trials 取平均 ± 標準差，並核對 `count_map->rx_count == repeat` 確保封包未提早被丟棄。
2. **「執行引擎 (`run_bench.sh`)」與「實驗定義 (`configs/*.conf`)」分離**：
   - 先前的 `run_exp5_bench.sh` 把 Hash 數 (`2 4 6 8`)、`sk_cm_*.ko` 與 `.o` 檔名寫死在迴圈裡。
   - 現在拆成資料驅動設定檔：每個 `.conf` 只需列出 `(X軸值 | 模式 | .o檔 | .ko檔 | 模組名)`，`run_bench.sh` 會自動處理 `insmod`、CPU 綁核 (`taskset`)、RCU 等待重試 `rmmod`，並輸出標準格式 CSV。
3. **`plot_bench.py` 完全通用**：
   - 自動讀取 CSV 與 `.conf` 的標題/X 軸名稱，自動適應 **2 種模式**（如 `exp1-2` 只有 `eNetSTL` + `Kernel`）或 **3 種模式**（`eBPF` + `Kernel` + `eNetSTL`），畫出仿 EuroSys '25 風格的斜線長條圖與加速百分比。

---

## 3. 快速上手流程（組員復現任一實驗）

假設你已經有編好 Linux 6.6 的 `eNetSTL/` 目錄，並將本 `bench_suite/` 放在其旁邊（同層目錄）：

### Step 1：在編譯容器內編譯 `bench_xdp` 與你認領的實驗（例如 `exp4`）
```bash
sudo docker run -it --rm \
  -v /你的路徑/eNetSTL:/root/enetstl \
  -v /你的路徑/bench_suite:/root/bench_suite \
  -w /root/bench_suite \
  enetstl-dev:v1 /bin/bash -c "./build_bench.sh /root/enetstl exp4"
```
> 若只需要重新編譯 `bench_xdp`，把最後的 `exp4` 省略即可。

### Step 2：啟動 QEMU/KVM（掛載 `eNetSTL` 與 `bench_suite` 兩個共享目錄）
```bash
qemu-system-x86_64 \
  --enable-kvm -cpu host -m 4G -smp 4 \
  -kernel /你的路徑/eNetSTL/linux/arch/x86/boot/bzImage \
  -append "root=/dev/vda1 rw console=ttyS0 nokaslr" \
  -drive file=rootfs.qcow2,format=qcow2,if=virtio \
  -drive file=seed.iso,format=raw,if=virtio \
  -virtfs local,path=/你的路徑/eNetSTL,mount_tag=enetstl,security_model=mapped-xattr \
  -virtfs local,path=/你的路徑/bench_suite,mount_tag=bench_suite,security_model=mapped-xattr \
  -netdev user,id=net0,hostfwd=tcp::2222-:22 \
  -device virtio-net-pci,netdev=net0 \
  -nographic
```

### Step 3：在 QEMU VM 內一鍵跑實驗
```bash
sudo mkdir -p /mnt/enetstl /mnt/bench_suite
sudo mount -t 9p -o trans=virtio enetstl /mnt/enetstl
sudo mount -t 9p -o trans=virtio bench_suite /mnt/bench_suite

cd /mnt/bench_suite
# 用法: sudo ./run_bench.sh <conf> [enetstl路徑] [repeat數] [trials數] [live模式0/1]
sudo ./run_bench.sh configs/exp5_countmin.conf /mnt/enetstl 2000000 5 0
```
結果會自動存到 `bench_suite/results/<EXP_NAME>_<std|live>.csv` 與 `.log`。

### Step 4：在 Host 畫圖
```bash
python3 bench_suite/plot_bench.py \
  bench_suite/results/exp5_countmin_std.csv \
  --config bench_suite/configs/exp5_countmin.conf
```

---

## 4. 新增自製延伸 NF（如 Bloom Filter / LRU Cache）只要 3 步

1. 把你的三版程式碼放到 `eNetSTL/src/bpf_kern/<my_nf>/`（與 `eNetSTL/src/LKMs/<my_nf>/`），確保 XDP 入口叫 `xdp_main` 且包含 `PACKET_COUNT_MAP_UPDATE`。
2. 複製 `configs/template_custom_nf.conf` 改成 `configs/my_nf.conf`，填入對應的 `.o` 與 `.ko` 路徑。
3. 依序執行 `build_bench.sh` → `run_bench.sh` → `plot_bench.py`，完全不用改測試與繪圖程式！
