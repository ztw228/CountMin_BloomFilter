# Bloom Filter NF 端對端實作與四模式效能評估（Phase 2：`exp_bf`）

本文件記錄將 [Phase 1（`hash_simd_bit` API）](README_micro.md) 整合進完整 XDP **Bloom Filter Network Function（`exp_bf`）** 的實作設計、編譯驗證步驟與實測分析。本實驗對齊論文 `exp5`（Count-min Sketch）的評估標準，進一步加入 **Linux 6.6 原生內建 `BPF_MAP_TYPE_BLOOM_FILTER`**，完成 **四模式（`NativeBPF` / `eBPF` / `eNetSTL` / `Kernel`）** 跨雜湊數 $k \in \{2, 4, 6, 8\}$、涵蓋 **Insert（Set Bits）** 與 **Lookup Hit（Test Bits）** 兩條熱路徑的端對端壓測。

---

## 1. 四種模式架構與實驗公平性控制

為確保四種實作能公平對照且精準歸因效能差異，全部模式遵守一致的實驗規格：

- **完整封包處理熱路徑**：所有 XDP 程式皆從真實封包緩衝區呼叫 `parse_pkt_5tuple()` 解析 Ethernet → IPv4 → TCP/UDP 13-byte 5-tuple，最後執行 `PACKET_COUNT_MAP_UPDATE` 並回傳 `XDP_DROP`。
- **完全一致的 8 KB（65,536-bit）位元陣列**：
  - `eBPF`、`eNetSTL` 與 `Kernel` 直接配置 `8192` bytes（`1024 × u64` = `65,536` bits）per-CPU bitmap。
  - `NativeBPF` 依 Linux 6.6 核心 `kernel/bpf/bloom_filter.c` 的配置公式 `roundup_pow_of_two((max_entries * k / 5) * 7)`，為 $k = 2, 4, 6, 8$ 精確設定 `max_entries = 16384, 8192, 6000, 4096`，確保核心內實際配置的 bitset 同樣嚴格為 **65,536 bits（8 KB）**。
- **混合雜湊策略（呼應論文 Listing 4 與 Phase 1 結論）**：
  - $k = 2$：改用 **CRC32C**（軟體 `crc32c` vs SSE4.2 硬體 `bpf_crc32c_sse` / 核心 `crc32c`），避免 AVX2 8-lane 只使用 2 通道造成浪費。
  - $k = 4, 6, 8$：改用 **xxHash32**（軟體迴圈 vs AVX2 8-lane `bpf_hash_simd_bit_{set,test}` / 核心 `xxh32_avx2_pkt5`），並統一採用 **test-before-set** 避免 Store Queue 壅塞。
- **Lookup Hit 正確性自檢**：首次封包（於 10,000 次 warmup 期間）自動執行一次 Insert 並標記 `init = 1`；正式量測期間每次 Lookup 皆斷言必為 Hit（否則回傳 `XDP_ABORTED` 跳過計數器，使 `rx_delta != 2000000` 立即暴露錯誤），並透過 `WRITE_ONCE(st->sink, ...)` 防止死碼消除。

### 四種模式對照表

| 維度                      | `NativeBPF`                   | `eBPF`             | `eNetSTL`                     | `Kernel` (LKM)                 |
| :------------------------ | :---------------------------- | :----------------- | :---------------------------- | :----------------------------- |
| **實作檔案**              | `native_bf.c`                 | `ebpf_bf.c`        | `enetstl_bf.c` + `eNetSTL.ko` | `lkm_bf.c` + `bf_{2,4,6,8}.ko` |
| **Map 類型**              | `BPF_MAP_TYPE_BLOOM_FILTER`   | `PERCPU_ARRAY`     | `PERCPU_ARRAY`                | `STATIC_CUSTOM_MAP` (per-CPU)  |
| **Bitmap 配置**           | 8 KB（全域共享）              | 8 KB（per-CPU）    | 8 KB（per-CPU）               | 8 KB（per-CPU）                |
| **雜湊實作（$k=2$）**     | 軟體 `jhash` × 2              | 軟體 `crc32c` × 2  | SSE4.2 `bpf_crc32c_sse` × 2   | 核心 SSE4.2 `crc32c` × 2       |
| **雜湊實作（$k=4,6,8$）** | 軟體 `jhash` × $k$            | 軟體 `xxh32` × $k$ | AVX2 `bpf_hash_simd_bit_*`    | 核心 AVX2 `xxh32_avx2_pkt5`    |
| **位元寫入方式**          | Atomic `set_bit` (`LOCK BTS`) | Test-before-set    | Test-before-set（kfunc 內）   | Test-before-set（LKM 內）      |
| **定位**                  | Linux 6.6 官方內建基線        | 純 eBPF 無外掛基線 | 元件化安全加速方案（主角）    | 專屬核心模組效能上限           |

---

## 2. Phase 2 檔案結構

```text
hash_simd_bit/
├── README_bf.md                                         # 本文件
├── README_micro.md                                      # Phase 1 文件：hash_simd_bit API 規格與微基準
├── overlay/src/
│   ├── bpf_kern/exp_bf/
│   │   ├── bf_config.h                                  # 共用參數（8 KB bitmap、8 組質數 seeds、bf_state）
│   │   ├── native_bf.c                                  # NativeBPF：Linux 6.6 原生 BPF_MAP_TYPE_BLOOM_FILTER
│   │   ├── ebpf_bf.c                                    # eBPF：純 eBPF（k=2 crc32c, k=4/6/8 xxh32）
│   │   ├── enetstl_bf.c                                 # eNetSTL（k=2 bpf_crc32c_sse, k=4/6/8 bpf_hash_simd_bit_*）
│   │   └── lkm_bf.c                                     # Kernel：STATIC_CUSTOM_MAP XDP 外殼（xdp_set / xdp_test_hit）
│   └── LKMs/exp_bf/
│       ├── Makefile                                     # 編譯 bf_2.ko ~ bf_8.ko（啟用 -mavx2）
│       ├── bf_lkm_common.h                              # Kernel LKM 共用實作（註冊 static_cmap、per-CPU 8 KB bitmap）
│       └── bf_{2,4,6,8}.c                               # 各 k 值入口（#define HASHFN_N k + include 共用標頭）
├── configs/
│   ├── exp_bf_set.conf                                  # Insert / Set Bits 16 組壓測設定（4 模式 × k=2,4,6,8）
│   └── exp_bf_test.conf                                 # Lookup Hit 16 組壓測設定（4 模式 × k=2,4,6,8）
└── results/phase2_bloom_filter/
    ├── exp_bf_set_std.csv                               # Insert 實測數據
    ├── exp_bf_set_std_comparison.png                    # Insert 雙圖對照（吞吐量 + 每包耗時）
    ├── exp_bf_set_std_throughput.png                    # Insert 吞吐量圖
    ├── exp_bf_set_std_processing_time.png               # Insert 每包耗時圖
    ├── exp_bf_test_std.csv                              # Lookup Hit 實測數據
    ├── exp_bf_test_std_comparison.png                   # Lookup Hit 雙圖對照（吞吐量 + 每包耗時）
    ├── exp_bf_test_std_throughput.png                   # Lookup Hit 吞吐量圖
    └── exp_bf_test_std_processing_time.png              # Lookup Hit 每包耗時圖
```

---

## 3. 編譯步驟（Docker `enetstl-dev:v1`）

```bash
# 1. 套用 patches 與 overlay 至 eNetSTL/（會同步複製 src/bpf_kern/exp_bf 與 src/LKMs/exp_bf）
./hash_simd_bit/apply.sh ./eNetSTL

# 2. 在 enetstl-dev:v1 容器內編譯 eNetSTL.ko（若尚未編譯）與全部 exp_bf BPF/LKM 產物
#    （請將 /你的專案路徑 換成實際本機路徑）
docker run --rm \
  -v /你的專案路徑/eNetSTL:/root/enetstl \
  -v /你的專案路徑/bench_suite:/root/bench_suite \
  enetstl-dev:v1 /bin/bash -c '
    export PATH="/root/.cargo/bin:$PATH"
    cd /root/enetstl/src/LKMs/eNetSTL && \
      make -C /root/enetstl/linux M=$PWD LLVM=1 KCFLAGS="-Wno-error" KRUSTFLAGS="-A warnings" modules && \
    /root/bench_suite/build_bench.sh /root/enetstl exp_bf
  '
```

編譯完成後可確認以下產物皆已產生：
- BPF 物件（`eNetSTL/install/bpf_kern_objs/`）：`native_bf.o`、`ebpf_bf.o`、`enetstl_bf.o`、`lkm_bf.o`
- Kernel 模組（`eNetSTL/src/LKMs/exp_bf/`）：`bf_2.ko`、`bf_4.ko`、`bf_6.ko`、`bf_8.ko`（搭配 `src/LKMs/eNetSTL/eNetSTL.ko`）

---

## 4. 完整驗證與繪圖步驟

### 4.1 在 QEMU/KVM Guest 執行四模式壓測
啟動 QEMU 並掛載 9p 目錄（`/mnt/enetstl`、`/mnt/bench_suite`、`/mnt/hash_simd_bit`，詳見 [README_micro.md §4](README_micro.md#4-完整驗證步驟qemukvm-guest)）後執行：

```bash
# 1. Bloom Filter Insert (Set Bits) — 4 Modes x k=2,4,6,8（2M pkts x 5 trials）
sudo /mnt/bench_suite/run_bench.sh \
  /mnt/hash_simd_bit/configs/exp_bf_set.conf /mnt/enetstl 2000000 5 0

# 2. Bloom Filter Lookup Hit (Test Bits) — 4 Modes x k=2,4,6,8（2M pkts x 5 trials）
sudo /mnt/bench_suite/run_bench.sh \
  /mnt/hash_simd_bit/configs/exp_bf_test.conf /mnt/enetstl 2000000 5 0
```

> `run_bench.sh` 會自動依測項切換載入／卸載 `eNetSTL.ko` 與 `bf_{2,4,6,8}.ko`，並將結果輸出至 `bench_suite/results/exp_bf_{set,test}_std.{csv,log}`。全部 32 組測項的 log 均須出現 `rx_delta=2000000 (retval=1)` 以確認 100% 命中與無異常。

### 4.2 在 Host 端繪製四模式比較圖

```bash
python3 bench_suite/plot_bench.py \
  bench_suite/results/exp_bf_set_std.csv \
  --config hash_simd_bit/configs/exp_bf_set.conf

python3 bench_suite/plot_bench.py \
  bench_suite/results/exp_bf_test_std.csv \
  --config hash_simd_bit/configs/exp_bf_test.conf
```

---

## 5. 實驗結果與深入分析

測試環境：QEMU/KVM（`--enable-kvm -cpu host`）、Linux 6.6.0（Rust + Custom Map）、AMD Ryzen 7 5800H、`taskset -c 1` 單核心固定、`BPF_PROG_TEST_RUN`（2M pkts × 5 trials，全部 32 組 `rx_delta=2000000`、`retval=1`）。

### 5.1 Bloom Filter Insert / Set Bits（`exp_bf_set`）實測結果

|  $k$  |            `NativeBPF`            |              `eBPF`               |               **`eNetSTL`**               |          `Kernel` (LKM)           | `eNetSTL` vs `eBPF` | `eNetSTL` vs `NativeBPF` | `eNetSTL` / `Kernel` |
| :---: | :-------------------------------: | :-------------------------------: | :---------------------------------------: | :-------------------------------: | :-----------------: | :----------------------: | :------------------: |
| **2** | 25.00 ± 0.00 ns<br>（40.00 Mpps） | 29.00 ± 1.73 ns<br>（34.58 Mpps） | **17.00 ± 0.00 ns**<br>（**58.82 Mpps**） | 16.00 ± 0.00 ns<br>（62.50 Mpps） |     **+70.1%**      |        **+47.1%**        |        94.1%         |
| **4** | 37.00 ± 0.00 ns<br>（27.03 Mpps） | 27.00 ± 0.00 ns<br>（37.04 Mpps） | **22.60 ± 0.55 ns**<br>（**44.27 Mpps**） | 22.00 ± 0.00 ns<br>（45.45 Mpps） |     **+19.5%**      |        **+63.8%**        |      **97.4%**       |
| **6** | 49.00 ± 0.00 ns<br>（20.41 Mpps） | 35.00 ± 0.00 ns<br>（28.57 Mpps） | **23.80 ± 0.45 ns**<br>（**42.03 Mpps**） | 23.00 ± 0.00 ns<br>（43.48 Mpps） |     **+47.1%**      |   **+105.9% (2.06×)**    |      **96.7%**       |
| **8** | 62.00 ± 0.00 ns<br>（16.13 Mpps） | 47.00 ± 0.00 ns<br>（21.28 Mpps） | **24.80 ± 0.45 ns**<br>（**40.33 Mpps**） | 24.00 ± 0.00 ns<br>（41.67 Mpps） |     **+89.5%**      |   **+150.0% (2.50×)**    |      **96.8%**       |

![Bloom Filter Insert 4-Mode Comparison](results/phase2_bloom_filter/exp_bf_set_std_comparison.png)

### 5.2 Bloom Filter Lookup Hit（`exp_bf_test`）實測結果

|  $k$  |            `NativeBPF`            |              `eBPF`               |               **`eNetSTL`**               |          `Kernel` (LKM)           | `eNetSTL` vs `eBPF` | `eNetSTL` vs `NativeBPF` | `eNetSTL` / `Kernel` |
| :---: | :-------------------------------: | :-------------------------------: | :---------------------------------------: | :-------------------------------: | :-----------------: | :----------------------: | :------------------: |
| **2** | 24.20 ± 0.45 ns<br>（41.33 Mpps） | 23.80 ± 0.45 ns<br>（42.03 Mpps） | **16.00 ± 0.00 ns**<br>（**62.50 Mpps**） | 16.40 ± 0.55 ns<br>（61.03 Mpps） |     **+48.7%**      |        **+51.2%**        |      **102.4%**      |
| **4** | 36.00 ± 0.71 ns<br>（27.79 Mpps） | 25.80 ± 0.45 ns<br>（38.77 Mpps） | **21.80 ± 0.45 ns**<br>（**45.89 Mpps**） | 21.60 ± 0.89 ns<br>（46.36 Mpps） |     **+18.4%**      |        **+65.1%**        |      **99.0%**       |
| **6** | 47.20 ± 0.45 ns<br>（21.19 Mpps） | 34.00 ± 0.71 ns<br>（29.42 Mpps） | **22.60 ± 0.55 ns**<br>（**44.27 Mpps**） | 22.40 ± 0.55 ns<br>（44.66 Mpps） |     **+50.5%**      |   **+108.9% (2.09×)**    |      **99.1%**       |
| **8** | 58.60 ± 0.55 ns<br>（17.07 Mpps） | 43.40 ± 0.55 ns<br>（23.04 Mpps） | **23.60 ± 0.55 ns**<br>（**42.39 Mpps**） | 22.80 ± 0.45 ns<br>（43.87 Mpps） |     **+84.0%**      |   **+148.3% (2.48×)**    |      **96.6%**       |

![Bloom Filter Lookup Hit 4-Mode Comparison](results/phase2_bloom_filter/exp_bf_test_std_comparison.png)

---

### 5.3 核心發現與討論

1. **`k = 2` 混合策略成功逆轉（驗證 Phase 1 結論）**：
   - 在 Phase 1 強制於 $k = 2$ 呼叫 AVX2 時略輸純 eBPF（-1.2%～-5.9%）；於 Phase 2 依論文 Listing 4 改用 SSE4.2 硬體 `bpf_crc32c_sse` 後，吞吐量大幅躍升至 **58.82 Mpps（Insert，+70.1%）** 與 **62.50 Mpps（Lookup Hit，+48.7%）**，徹底消除低 $k$ 值的 SIMD 浪費。
2. **元件化抽象幾乎零損耗，逼近專屬 Kernel LKM 效能天花板**：
   - 在 $k = 4, 6, 8$ 時，`eNetSTL` 與把整張 Bloom Filter 寫死進核心的 `Kernel` LKM 差距僅 **0.2～0.8 ns/pkt**，吞吐量達到核心上限的 **96.6%～99.1%**。
   - 這證明 eNetSTL 將記憶體管理與控制邏輯保留在安全可驗證的 eBPF 端、僅將熱點抽為通用 kfunc（`bpf_hash_simd_bit_{set,test}`）的架構，既保留了開發彈性與 Verifier 安全性，又幾乎不犧牲效能。
3. **大幅超越 Linux 6.6 原生 `BPF_MAP_TYPE_BLOOM_FILTER`（最高 2.50×）**：
   - `NativeBPF` 的每包耗時隨 $k$ 呈嚴格線性膨脹（Insert `25 → 37 → 49 → 62 ns`，Lookup `24.2 → 36.0 → 47.2 → 58.6 ns`，每多 2 個雜湊增加 ~12 ns），至 $k = 8$ 時吞吐量僅剩 **16.1～17.1 Mpps**，不僅大幅落後 `eNetSTL`（**2.48×～2.50×**），在 $k \ge 4$ 時甚至落後手寫純 `eBPF` 約 27%～31%。
   - 對照核心原始碼 `linux/kernel/bpf/bloom_filter.c` 可直接歸因：(a) 內建實作使用純軟體 `jhash()` 循序迴圈、缺乏 SIMD 向量化；(b) 採用全域共享 bitmap 且 Insert 執行 atomic `set_bit()`（`LOCK BTS`），而非 per-CPU 無鎖讀寫。
4. **AVX2 8-Lane 高度擴展性**：
   - 當雜湊數從 $k = 4$ 翻倍至 $k = 8$（誤判率大幅降低的常見實務配置）時，`NativeBPF` 耗時增加 **+22.6～+25.0 ns**、純 `eBPF` 增加 **+17.6～+20.0 ns**，而 `eNetSTL` 僅微幅增加 **+1.8～+2.2 ns**（`22.6 → 24.8 ns`、`21.8 → 23.6 ns`），因為 8 個雜湊值已在單次 AVX2 向量運算中同時算畢，新增的成本僅為多幾次 L1 Cache 位元存取。
