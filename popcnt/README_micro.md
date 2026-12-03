# eNetSTL 擴充 API：`popcnt`（Phase 1：API 實作與單元件微基準）

本資料夾依小組 **方案 1（`patches/` + `overlay/` + `apply.sh`）** 規範整理，補齊 EuroSys '25 論文 Table 2 列出（**Bit Manipulation：`ffs / popcnt`**）但開源倉庫僅實作 `ffs`、尚未實作 **`popcnt`** 的核心 kfunc API（基準上游 commit：`1399664`）。

> **文件索引**：
> - **Phase 1（本文件）**：`bpf_popcnt_{u32,u64,mem}` kfunc 實作、單元驗證與單 API 純運算微基準（`results/phase1_micro/`）
> - **Phase 2（獨立文件）**：[README_rih.md](README_rih.md) — 寬版 Rank-Indexed Hashing（RIH）完整 XDP NF（`eBPF` / `eNetSTL` / `Kernel` 三模式對照，對應 `results/phase2_rih/`）

---

## 1. 新增 kfunc API 規格

對齊原作者於 `src/LKMs/eNetSTL/module.c` 實作 `bpf_tzcnt_u32` 與 `bpf_ffs` 的命名風格，同時提供**基礎純量版**與**批次位元圖記憶區間版**三個 kfunc：

```c
// 1. 32-bit 純量硬體 POPCNT（編譯為單條 popcnt %edi, %eax）
u32 bpf_popcnt_u32(u32 val);

// 2. 64-bit 純量硬體 POPCNT（編譯為單條 popcnt %rdi, %rax）
u32 bpf_popcnt_u64(u64 val);

// 3. 連續記憶體／位元圖區間 POPCNT（計算 [mem, mem + size__sz) 中所有 1 的總數）
//    回傳：>= 0（位元為 1 的總數）；-EINVAL（mem 為空或 size__sz > 1 MiB）
int bpf_popcnt_mem(const void *mem, u64 size__sz);
```

**安全與實作設計重點**：
- `bpf_popcnt_u32` / `bpf_popcnt_u64`：透過 `__builtin_popcount` / `__builtin_popcountll`（搭配 `eNetSTL/Makefile` 的 `-mavx2 -mbmi`）編譯為極簡 3 指令序列（`endbr64; popcnt; ret`），無額外 stack frame 開銷。
- `bpf_popcnt_mem`：
  - 參數 `mem` 搭配 `size__sz` 交由 Linux 6.6 eBPF Verifier 靜態驗證記憶體邊界；核心端另行檢查空指標與 `1 MiB` 上限，`size == 0` 時安全回傳 `0`。
  - **混合硬體加速路徑**：
    - `size >= 256 B`：採 **AVX2 `vpshufb` 查表 + `vpsadbw` 歸約**，每輪外迴圈處理 256 Bytes（8 × 32 B 向量，每 byte 累加最大值 `64 <= 255` 絕不溢位）。
    - `size < 256 B` 與餘數：採 **4-way unrolled 硬體 `POPCNT`** 處理 32 B / 8 B 區塊，並支援任意 1～7 Bytes 非對齊尾部。

---

## 2. 檔案結構與對應位置

```text
popcnt/
├── README_micro.md                                      # Phase 1 文件：API 規格、單元測試與微基準
├── README_rih.md                                        # Phase 2 文件：寬版 Rank-Indexed Hashing NF（3 模式實測）
├── apply.sh                                             # 一鍵套用至 eNetSTL/
├── patches/
│   └── 0001-register-popcnt.patch                       # 修改 eNetSTL/src/LKMs/eNetSTL/module.c（僅 22 行新增）
├── overlay/
│   └── src/
│       ├── LKMs/
│       │   ├── eNetSTL/ext_popcnt.h                     # 新 API 實作本體（獨立標頭檔減少多人合併衝突）
│       │   └── exp_rih/                                 # Phase 2：Kernel LKM RIH（詳見 README_rih.md）
│       └── bpf_kern/
│           ├── test_popcnt/
│           │   ├── popcnt_swar.h                        # 純 eBPF 最優 SWAR 參考實作（對齊核心 __sw_hweight）
│           │   ├── test_popcnt.c                        # 層次 1 & 2：5 大組功能、全路徑與邊界單元測試
│           │   ├── micro_popcnt_ebpf.c                  # 層次 3：純 eBPF SWAR 微基準 + noop 底噪
│           │   └── micro_popcnt_enetstl.c               # 層次 3：eNetSTL 硬體 POPCNT / AVX2 kfunc 微基準
│           └── exp_rih/                                 # Phase 2：3 模式完整 RIH NF（詳見 README_rih.md）
├── configs/
│   ├── micro_popcnt_u64.conf                            # Phase 1：純量 popcnt_u64 壓測設定（N = 1, 4, 8, 16）
│   ├── micro_popcnt_mem.conf                            # Phase 1：區間 popcnt_mem 壓測設定（64, 256, 1024, 4096 B）
│   └── exp_rih.conf                                     # Phase 2：寬版 RIH 壓測設定（3 模式 × 64/256/512/1024 B）
└── results/
    ├── phase1_micro/                                    # Phase 1 實驗結果（單 API 微基準）
    │   ├── micro_popcnt_u64_std.csv
    │   ├── micro_popcnt_u64_std_comparison.png
    │   ├── micro_popcnt_u64_std_throughput.png
    │   ├── micro_popcnt_u64_std_processing_time.png
    │   ├── micro_popcnt_mem_std.csv
    │   ├── micro_popcnt_mem_std_comparison.png
    │   ├── micro_popcnt_mem_std_throughput.png
    │   └── micro_popcnt_mem_std_processing_time.png
    └── phase2_rih/                                      # Phase 2 實驗結果（3 模式寬版 RIH NF）
        ├── exp_rih_std.csv
        └── exp_rih_std_{comparison,throughput,processing_time}.png
```

---

## 3. 編譯步驟（套用後於 Docker 容器執行）

```bash
# 1. 套用 patch 與 overlay（若本地 eNetSTL/ 已套用過會自動略過）
./popcnt/apply.sh ./eNetSTL

# 2. 在 enetstl-dev:v1 容器內重編 eNetSTL.ko 與全部 API 測試程式
#    （請將 /你的專案路徑 換成實際本機路徑）
docker run --rm \
  -v /你的專案路徑/eNetSTL:/root/enetstl \
  -v /你的專案路徑/bench_suite:/root/bench_suite \
  enetstl-dev:v1 /bin/bash -c '
    export PATH="/root/.cargo/bin:$PATH"
    cd /root/enetstl/src/LKMs/eNetSTL && \
      make -C /root/enetstl/linux M=$PWD LLVM=1 KCFLAGS="-Wno-error" KRUSTFLAGS="-A warnings" modules && \
    /root/bench_suite/build_bench.sh /root/enetstl test_popcnt
  '
```

---

## 4. 完整驗證步驟（QEMU/KVM Guest）

### 前置：啟動 QEMU 並提供專案目錄給 Guest
以下為 **9p virtfs 共享目錄**啟動範例（若不使用 9p，改以 `scp -P 2222` 複製 `eNetSTL.ko`、`bench_xdp`、`*.o` 與 `configs/*.conf` 進 VM 即可）：

```bash
# Host 端啟動 QEMU/KVM（-cpu host 透傳 POPCNT/AVX2/BMI）
qemu-system-x86_64 \
  --enable-kvm -cpu host -m 4G -smp 4 \
  -kernel /你的專案路徑/eNetSTL/linux/arch/x86/boot/bzImage \
  -append "root=/dev/vda1 rw console=ttyS0 nokaslr" \
  -drive file=rootfs.qcow2,format=qcow2,if=virtio \
  -drive file=seed.iso,format=raw,if=virtio \
  -virtfs local,path=/你的專案路徑/eNetSTL,mount_tag=enetstl,security_model=mapped-xattr \
  -virtfs local,path=/你的專案路徑/bench_suite,mount_tag=bench_suite,security_model=mapped-xattr \
  -virtfs local,path=/你的專案路徑/popcnt,mount_tag=popcnt,security_model=mapped-xattr \
  -netdev user,id=net0,hostfwd=tcp::2222-:22 \
  -device virtio-net-pci,netdev=net0 \
  -nographic
```

登入 VM 後掛載共享目錄：
```bash
sudo mkdir -p /mnt/enetstl /mnt/bench_suite /mnt/popcnt
sudo mount -t 9p -o trans=virtio enetstl /mnt/enetstl
sudo mount -t 9p -o trans=virtio bench_suite /mnt/bench_suite
sudo mount -t 9p -o trans=virtio popcnt /mnt/popcnt
```

### 層次 1 & 2：模組載入、Verifier 驗證與 5 大組單元自我檢查
```bash
# 1. 載入新版 eNetSTL.ko（註冊 bpf_popcnt_{u32,u64,mem} 至 XDP BTF）
sudo insmod /mnt/enetstl/src/LKMs/eNetSTL/eNetSTL.ko

# 2. 執行單元測試（5 大組全過會印出 rx_delta=1 (retval=2) [XDP_PASS]；失敗為 retval=0）
sudo /mnt/bench_suite/bin/bench_xdp \
  /mnt/enetstl/install/bpf_kern_objs/test_popcnt.o 1 1 0

# 3. 卸載模組（等 1 秒讓 BPF RCU 釋放引用）
sleep 1 && sudo rmmod eNetSTL
```
測試涵蓋：(1) `bpf_popcnt_u32` 7 組邊界值與 SWAR 交叉比對；(2) `bpf_popcnt_u64` 7 組邊界值與 SWAR 交叉比對；(3) `bpf_popcnt_mem` 覆蓋 `0, 1, 3, 7, 8, 13, 32, 64, 100, 255, 256, 261, 4096` bytes 全部內部路徑（零長度、純尾部、純量 unrolled、AVX2 + 尾部）；(4) 4096 B 全 0（`0`）與全 1（`32768`）極端測試；(5) `1024 B` 與非對齊 `257 B` 交替位元樣式驗證。

### 層次 3：單 API 純運算微基準（純量 `u64` vs 區間 `mem`）
純 eBPF 對照組採用最優 **SWAR**（`swar_popcnt64`，對齊核心 `__sw_hweight64`）而非低效逐位元迴圈，確保公平比較：

```bash
# 1. 空迴圈底噪基準（BPF_PROG_TEST_RUN + per-CPU map lookup 固定開銷）
sudo taskset -c 1 /mnt/bench_suite/bin/bench_xdp \
  /mnt/enetstl/install/bpf_kern_objs/micro_popcnt_ebpf.o 2000000 5 0 xdp_baseline_noop

# 2. 純量 popcnt_u64 微基準（N = 1, 4, 8, 16 words；2M pkts x 5 trials）
sudo /mnt/bench_suite/run_bench.sh \
  /mnt/popcnt/configs/micro_popcnt_u64.conf /mnt/enetstl 2000000 5 0

# 3. 區間 popcnt_mem 微基準（Bitmap = 64, 256, 1024, 4096 bytes；2M pkts x 5 trials）
sudo /mnt/bench_suite/run_bench.sh \
  /mnt/popcnt/configs/micro_popcnt_mem.conf /mnt/enetstl 2000000 5 0
```

### 繪製層次 3 圖表（回到 Host 執行）
```bash
python3 bench_suite/plot_bench.py \
  bench_suite/results/micro_popcnt_u64_std.csv \
  --config popcnt/configs/micro_popcnt_u64.conf

python3 bench_suite/plot_bench.py \
  bench_suite/results/micro_popcnt_mem_std.csv \
  --config popcnt/configs/micro_popcnt_mem.conf
```

---

## 5. 實驗結果與技術分析

測試環境：QEMU/KVM（`--enable-kvm -cpu host`）、Linux 6.6.0（Rust + Custom Map）、AMD Ryzen 7 5800H、`taskset -c 1` 單核心固定、`BPF_PROG_TEST_RUN`（2M pkts × 5 trials，全部 80 次 trial 皆通過 `rx_delta=2000000`、`retval=1`）。

### 5.1 層次 1 & 2 驗證與空基準結果
- **功能與全路徑單元測試**：`test_popcnt.o` 通過全部 5 大組驗證（`rx_delta=1`, `retval=2 [XDP_PASS]`），`insmod`/`rmmod` 無核心錯誤。
- **固定底噪基準（`xdp_baseline_noop`）**：**`7.00 ± 0.00 ns/pkt`**（`142.86 Mpps`），用於下方扣除固定開銷以估算純演算法耗時。

### 5.2 層次 3a：純量 `bpf_popcnt_u64`（每包連續呼叫 $N$ 次）

| 每包 `u64` 數 $N$ | 純 eBPF（展開 SWAR，總 / 純演算法） | eNetSTL（`bpf_popcnt_u64` × $N$，總 / 純演算法） | 總吞吐量變化 |
| :---: | :---: | :---: | :---: |
| **1** | 7.00 ± 0.00 ns（~0.0 ns） | 8.00 ± 0.00 ns（1.00 ns） | -12.5% |
| **4** | 10.80 ± 0.45 ns（3.80 ns） | 11.20 ± 0.45 ns（4.20 ns） | -3.6% |
| **8** | 15.20 ± 0.45 ns（8.20 ns） | 15.60 ± 0.55 ns（8.60 ns） | -2.5% |
| **16** | 23.60 ± 0.55 ns（16.60 ns） | 23.60 ± 0.55 ns（16.60 ns） | +0.0% |

![Scalar popcnt_u64 Microbenchmark](results/phase1_micro/micro_popcnt_u64_std_comparison.png)

### 5.3 層次 3b：區間位元圖 `bpf_popcnt_mem`（單次呼叫掃描整塊 Bitmap）

| Bitmap 大小<br>（Bytes / `u64` 數） | 純 eBPF（SWAR，總 / 扣底純演算法） | **eNetSTL（`bpf_popcnt_mem`，總 / 扣底純演算法）** | 總吞吐量提升（倍率） | 純演算法加速比 |
| :---: | :---: | :---: | :---: | :---: |
| **64 B**（8 words） | 14.40 ± 0.55 ns（7.40 ns） | **10.00 ± 0.00 ns（3.00 ns）** | **+43.8%（1.44×）** | **2.47×** |
| **256 B**（32 words） | 50.20 ± 1.10 ns（43.20 ns） | **13.00 ± 0.00 ns（6.00 ns）** | **+286.0%（3.86×）** | **7.20×** |
| **1024 B**（128 words） | 180.80 ± 2.39 ns（173.80 ns） | **24.00 ± 0.71 ns（17.00 ns）** | **+654.1%（7.54×）** | **10.22×** |
| **4096 B**（512 words） | 685.20 ± 4.44 ns（678.20 ns） | **72.20 ± 0.45 ns（65.20 ns）** | **+848.6%（9.49×）** | **10.43×** |

![Memory Bitmap popcnt_mem Microbenchmark](results/phase1_micro/micro_popcnt_mem_std_comparison.png)

### 5.4 關鍵發現與深度驗證

1. **量化驗證「細粒度 kfunc 呼叫邊界開銷」對單指令 API 的限制**：
   - 雖然 `objdump -d` 確認 `bpf_popcnt_u64` 僅編譯為極簡 3 指令（`endbr64; popcnt %rdi,%rax; ret`），但每包逐字組跨 BPF→Kernel 呼叫邊界的斜率約為 **`~1.04 ns/word`**（`call/ret` 與暫存器保存開銷），幾乎與 Zen 3 超純量管線執行展開後內聯 SWAR 的 **`~1.11 ns/word`** 打平。
   - 因此單純逐字組呼叫 `bpf_popcnt_u64` 雖能將 BPF bytecode 體積大幅縮小 **4.1×**（`N = 16` 時 `792 B` vs `3280 B`），但對比已優化的內聯 SWAR 並無顯著吞吐量紅利。
2. **粗粒度批次 API（`bpf_popcnt_mem`）徹底釋放硬體 `POPCNT` + AVX2 潛力**：
   - 同為 8 個 `u64`（64 B / 單一 Cache Line），逐次呼叫 `bpf_popcnt_u64` 8 次需 `15.6 ns`，改為單次呼叫 `bpf_popcnt_mem(buf, 64)` 即降至 **`10.0 ns`**（對比純 eBPF 提升 **+43.8%**，純演算法達 **2.47×**）。
   - 當 bitmap 擴大至 `256 B ~ 4096 B` 進入 AVX2 `vpshufb` + `vpsadbw` 向量快路徑後，總吞吐量暴增 **+286.0%～+848.6%（最高 9.49×，純演算法 10.43×）**；4096 B 扣底純耗時僅 `65.2 ns`，等效頻寬達 **62.8 GB/s**，幾乎打滿 Zen 3 L1 Data Cache 雙通道 256-bit 讀取上限。
3. **為 Phase 2（寬版 Rank-Indexed Hashing NF）提供直接設計依據**：
   - 實驗結果直接印證 eNetSTL 論文「將熱點迴圈整批移入單次 kfunc 邊界內執行」的核心哲學；在 Phase 2 實作寬版 RIH 時，利用 `bpf_popcnt_mem` 計算多字組前綴 rank 即可在完整封包處理熱路徑上穩定釋放硬體與 SIMD 加速優勢。
