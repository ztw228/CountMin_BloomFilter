# 寬版 Rank-Indexed Hashing（RIH）NF 實作與三模式效能評估（Phase 2：`exp_rih`）

本文件記錄將 [Phase 1（`popcnt` API）](README_micro.md) 整合進 EuroSys '25 論文 Table 2 直接點名的經典網路流表資料結構——**Rank-Indexed Hashing（RIH）**——的完整 XDP Network Function（`exp_rih`）實作設計、編譯驗證步驟與三模式實測分析。

> **為何是三模式（無 `NativeBPF`）？**
> 經檢查本專案 Linux 6.6 核心（`kernel/bpf/` 與 `uapi/linux/bpf.h`），純 eBPF 介面並沒有任何原生的 `popcnt` / `hweight` helper、kfunc 或 RIH BPF map（不像 Bloom Filter 有內建 `BPF_MAP_TYPE_BLOOM_FILTER`）；因此本實驗採用與論文 `exp5`、`exp8` 完全一致的 **三模式對照（`eBPF` / `eNetSTL` / `Kernel` LKM）**。

---

## 1. 寬版 RIH 架構與實驗公平性控制

**Rank-Indexed Hashing（RIH，SIGCOMM '08）** 的核心想法是消除傳統 Hash Table 中的大量空槽位：每個 Bucket 以一張緊湊的 **佔用位元圖（Occupancy Bitmap）** 記錄哪些邏輯槽位有活躍流，而實際流項目（`fingerprint + pkt_cnt`）緊密壓縮排放在連續陣列 `entries[]` 中。查表時先檢查目標位元是否為 `1`，命中後透過 **`rank(bitmap, bit_pos)`**（計算 `bit_pos` 之前共有幾個 `1`）直接定位該流在壓縮陣列中的實體索引：

$$\text{rank}(\text{bitmap}, \text{bit\_pos}) = \underbrace{\text{popcnt}(\text{bitmap}[0 \dots \text{word\_idx}-1])}_{\text{完整前綴字組（}\text{word\_idx} \times 8\text{ bytes）}} + \underbrace{\text{popcnt}\big(\text{bitmap}[\text{word\_idx}] \ \& \ ((1\text{ULL} \ll \text{bit\_off}) - 1)\big)}_{\text{尾端字組遮罩}}$$

為確保三種模式能公平對照且精準歸因 `popcnt` 的加速貢獻，全部實作遵守一致規格：

- **相同完整封包熱路徑**：三模式皆從真實封包呼叫 `parse_pkt_5tuple()` 解析 13-byte 5-tuple、使用**完全相同的 `xxh32`（預設種子 `0xec5853`）**計算雜湊與 fingerprint、驗證 `entries[rank].fp == fp` 並累加流計數器 `pkt_cnt += 1`，最後更新 `PACKET_COUNT_MAP_UPDATE` 並回傳 `XDP_DROP`。
- **相同相對查表位置（高位元截斷）**：以 `bit_pos = h >> (32 - BITS_SHIFT)` 擷取槽位索引，使測試封包在四種 Bucket Bitmap 寬度（`64 / 256 / 512 / 1024` bytes，即 `512 / 2048 / 4096 / 8192` bits）下的相對位置皆恆定落在 **62.7%**（前綴掃描長度依序為 **`40 / 160 / 320 / 640` bytes**），同時涵蓋 `popcnt_mem` 的小尺寸純量路徑（`< 256 B`）與 AVX2 向量路徑（`>= 256 B`）。
- **相同負載率與記憶體規模**：於首次封包（10,000 次 warmup 期間）自動以 25% 佔用率樣式（`0x1111111111111111ULL`）初始化 bitmap 並寫入目標流條目；每核結構體約 `17 KB`（低於 Linux 32 KB per-CPU 上限），確保 `BPF_MAP_TYPE_PERCPU_ARRAY` 與核心 LKM `alloc_percpu_gfp` 完全對等。
- **執行期 100% 正確性自檢**：每次封包若佔用位元為 `0`、rank 越界或 `entries[rank].fp != fp` 皆立刻回傳 `XDP_ABORTED`（跳過計數器導致 `rx_delta != 2000000`）。

### 三種模式對照表

| 維度 | `eBPF`（純軟體基線） | `eNetSTL`（元件化加速） | `Kernel`（專屬 LKM 上限） |
| :--- | :--- | :--- | :--- |
| **實作檔案** | `ebpf_rih.c` | `enetstl_rih.c` + `eNetSTL.ko` | `lkm_rih.c` + `rih_{64,256,512,1024}.ko` |
| **Map 類型** | `PERCPU_ARRAY` | `PERCPU_ARRAY` | `STATIC_CUSTOM_MAP` (per-CPU) |
| **雜湊函式** | `xxh32(pkt, 13, 0xec5853)` | `xxh32(pkt, 13, 0xec5853)` | 相同 `rih_xxh32_pkt5(pkt, 0xec5853)` |
| **前綴 Rank 計算** | 有界迴圈 SWAR `rih_swar_popcnt64` | **`bpf_popcnt_mem`**（單次 kfunc） | 核心內聯 `popcnt_mem`（`ext_popcnt.h`） |
| **尾端字組計算** | SWAR `rih_swar_popcnt64` | **`bpf_popcnt_u64`** | 核心內聯 `popcnt_u64` |
| **定位** | 純 eBPF 無外掛最優 SWAR 基線 | 兼顧 eBPF 安全性、彈性與硬體加速 | 寫死整張表的核心模組上限 |

---

## 2. Phase 2 檔案結構

```text
popcnt/
├── README_rih.md                                        # 本文件
├── README_micro.md                                      # Phase 1 文件：popcnt API 規格與單元件微基準
├── overlay/src/
│   ├── bpf_kern/exp_rih/
│   │   ├── rih_config.h                                 # 共用參數（RIH_SEED、rih_bucket、SWAR 參考）
│   │   ├── ebpf_rih.c                                   # eBPF：純 SWAR RIH（xdp_rih_{64,256,512,1024}）
│   │   ├── enetstl_rih.c                                # eNetSTL：bpf_popcnt_mem + bpf_popcnt_u64
│   │   └── lkm_rih.c                                    # Kernel：STATIC_CUSTOM_MAP XDP 外殼（xdp_main）
│   └── LKMs/exp_rih/
│       ├── Makefile                                     # 編譯 rih_{64,256,512,1024}.ko（-mavx2 -mbmi）
│       ├── rih_lkm_common.h                             # Kernel LKM 共用實作（直接複用 ext_popcnt.h）
│       └── rih_{64,256,512,1024}.c                      # 各寬度入口（定義 RIH_BITMAP_BYTES / RIH_BITS_SHIFT）
├── configs/
│   └── exp_rih.conf                                     # 12 組壓測設定（3 模式 × 64/256/512/1024 B）
└── results/phase2_rih/
    ├── exp_rih_std.csv                                  # 實測數據
    ├── exp_rih_std_comparison.png                       # 雙圖對照（吞吐量 + 每包耗時）
    ├── exp_rih_std_throughput.png                       # 吞吐量圖
    └── exp_rih_std_processing_time.png                  # 每包耗時圖
```

---

## 3. 編譯步驟（Docker `enetstl-dev:v1`）

```bash
# 1. 套用 patches 與 overlay 至 eNetSTL/（同步複製 exp_rih 的 BPF 與 LKM 原始碼）
./popcnt/apply.sh ./eNetSTL

# 2. 在 enetstl-dev:v1 容器內編譯 eNetSTL.ko（若尚未編譯）與全部 exp_rih 產物
#    （請將 /你的專案路徑 換成實際本機路徑）
docker run --rm \
  -v /你的專案路徑/eNetSTL:/root/enetstl \
  -v /你的專案路徑/bench_suite:/root/bench_suite \
  enetstl-dev:v1 /bin/bash -c '
    export PATH="/root/.cargo/bin:$PATH"
    cd /root/enetstl/src/LKMs/eNetSTL && \
      make -C /root/enetstl/linux M=$PWD LLVM=1 KCFLAGS="-Wno-error" KRUSTFLAGS="-A warnings" modules && \
    /root/bench_suite/build_bench.sh /root/enetstl exp_rih
  '
```

編譯完成後可確認以下產物：
- BPF 物件（`eNetSTL/install/bpf_kern_objs/`）：`ebpf_rih.o`、`enetstl_rih.o`、`lkm_rih.o`
- Kernel 模組（`eNetSTL/src/LKMs/exp_rih/`）：`rih_64.ko`、`rih_256.ko`、`rih_512.ko`、`rih_1024.ko`

---

## 4. 完整驗證與繪圖步驟

### 4.1 在 QEMU/KVM Guest 執行三模式壓測
啟動 QEMU 並掛載 9p 目錄（`/mnt/enetstl`、`/mnt/bench_suite`、`/mnt/popcnt`，詳見 [README_micro.md §4](README_micro.md#4-完整驗證步驟qemukvm-guest)）後執行：

```bash
# 寬版 RIH 流表查詢壓測 — 3 Modes x 64, 256, 512, 1024 bytes（2M pkts x 5 trials）
sudo /mnt/bench_suite/run_bench.sh \
  /mnt/popcnt/configs/exp_rih.conf /mnt/enetstl 2000000 5 0
```

> 全部 12 組（60 次 trial）的 log 均須出現 `rx_delta=2000000 (retval=1)`，確認三模式皆 100% 通過佔用檢查、Rank 索引定位與 fingerprint 驗證。

### 4.2 在 Host 端繪製三模式比較圖

```bash
python3 bench_suite/plot_bench.py \
  bench_suite/results/exp_rih_std.csv \
  --config popcnt/configs/exp_rih.conf
```

---

## 5. 實驗結果與深入分析

測試環境：QEMU/KVM（`--enable-kvm -cpu host`）、Linux 6.6.0（Rust + Custom Map）、AMD Ryzen 7 5800H、`taskset -c 1` 單核心固定、`BPF_PROG_TEST_RUN`（2M pkts × 5 trials，全部 12 組 `rx_delta=2000000`、`retval=1`）。

### 5.1 實測數據表（`exp_rih`）

| Bitmap 寬度<br>（Bytes / 槽數 / 實掃前綴） | `eBPF`（純 SWAR） | **`eNetSTL`**（`popcnt_mem` + `u64`） | `Kernel`（LKM） | `eNetSTL` vs `eBPF` | `eNetSTL` / `Kernel` |
| :-: | :-: | :-: | :-: | :-: | :-: |
| **64 B**（512 bits / 40 B） | 22.20 ± 0.45 ns<br>（45.06 Mpps） | **19.80 ± 0.84 ns**<br>（**50.58 Mpps**） | 20.00 ± 0.00 ns<br>（50.00 Mpps） | **+12.3%** | **101.2%** |
| **256 B**（2048 bits / 160 B） | 37.00 ± 0.71 ns<br>（27.03 Mpps） | **20.60 ± 0.89 ns**<br>（**48.61 Mpps**） | 21.00 ± 0.00 ns<br>（47.62 Mpps） | **+79.8% (1.80×)** | **102.1%** |
| **512 B**（4096 bits / 320 B） | 56.40 ± 0.89 ns<br>（17.73 Mpps） | **27.40 ± 0.55 ns**<br>（**36.51 Mpps**） | 29.00 ± 0.00 ns<br>（34.48 Mpps） | **+105.9% (2.06×)** | **105.9%** |
| **1024 B**（8192 bits / 640 B） | 96.00 ± 0.71 ns<br>（10.42 Mpps） | **31.40 ± 0.55 ns**<br>（**31.85 Mpps**） | 31.20 ± 0.45 ns<br>（32.06 Mpps） | **+205.7% (3.06×)** | **99.3%** |

![Rank-Indexed Hashing 3-Mode Comparison](results/phase2_rih/exp_rih_std_comparison.png)

---

### 5.2 核心發現與技術討論

1. **即使在 `< 256 B` 未啟用 AVX2 時，仍穩定超越純 eBPF（+12.3%～+79.8%）**：
   - 門檻為 **256 Bytes（2,048 bits）**；在 `64 B`（實掃前綴 `40 B` = 5 個 `u64`）與 `256 B`（實掃前綴 `160 B` = 20 個 `u64`）時走的是 `popcnt_mem` 的 **4-way unrolled 硬體 `POPCNT` 路徑**（無 AVX2）。
   - 與 Phase 1 `micro_popcnt_u64`（每算 1 個 `u64` 就跨一次邊界）不同，這裡呼叫 `bpf_popcnt_mem` **全程只跨 1 次 kfunc 邊界**，並於核心內以 4 路獨立累加器指令級並行（ILP）執行硬體 `POPCNT`，因此在 `256 B` 寬度下就已把延遲從 `37.0 ns` 壓低至 **`20.6 ns`（+79.8%）**。
2. **進入 AVX2 路徑（`>= 256 B` 前綴）後擴展斜率比純 eBPF 低近 10 倍**：
   - `256 B → 512 B`（前綴 `160 B → 320 B`）跨入 AVX2 `vpshufb` + `vpsadbw` 區間，需支付一次性 `vzeroupper` 切換開銷（`20.6 → 27.4 ns`），但此時已比純 eBPF（`56.4 ns`）快 **+105.9%（2.06×）**。
   - `512 B → 1024 B`（前綴再翻倍 `320 B → 640 B`）時，AVX2 切換成本已攤提完畢，`eNetSTL` **僅增加 +4.0 ns**（`27.4 → 31.4 ns`），反之純 eBPF 暴增 **+39.6 ns**（`56.4 → 96.0 ns`），最終端對端吞吐量提升達 **+205.7%（3.06×）**。
3. **完全追平（甚至微幅領先）專屬 `Kernel` LKM（99.3%～105.9%）**：
   - `eNetSTL` 透過 `PERCPU_ARRAY`（BPF JIT 內聯查表）搭配靜態直接呼叫的 kfunc，免去 `Kernel` LKM（`STATIC_CUSTOM_MAP`）每次 `bpf_map_lookup_elem` 的函式指標間接呼叫（`map->ops->map_lookup_elem`）開銷；因此在保有 eBPF 安全性與開發彈性的前提下，於全部 4 個寬度下達成與專屬核心模組同等甚至略優的效能。
