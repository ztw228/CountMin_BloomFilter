# eNetSTL 擴充 API：`reduce_simd`（AVX2 平行最小／最大值 + 索引）

本資料夾依小組 **方案 1（`patches/` + `overlay/` + `apply.sh`）** 規範整理，補齊 EuroSys '25 論文 Table 2 列出、但開源倉庫（上游 commit `1399664`）未實作的 **`reduce_simd`**。結構與 `popcnt/` 相同：

- **Phase 1**：API 實作、單元測試、單 API 微基準
- **Phase 2**：用它做一個完整 NF：**組相連 LRU Flow Cache**（eBPF／eNetSTL／Kernel 三模式，加一組消融實驗）

> ✅ **狀態**：已在 QEMU/KVM（Linux 6.6 + 作者 patch，`-cpu host`）完成全部實驗；單元測試通過，微基準與 LRU 三模式／消融結果見第 5 節。
> 測試硬體：GCP `n2-standard-8`（Intel Xeon，L1 開巢狀虛擬化），環境建置腳本見 `gcp/`。與組員的 Ryzen 5800H 硬體不同，比較時請以「同一台機器上的相對倍率」為準。

---

## 1. 新增 kfunc API 規格

```c
// 在 [arr, arr + arr__sz) 的 u32 陣列中找最小值／最大值（無號比較）
// 回傳打包成一個 u64：低 32 位元 = 值，高 32 位元 = 「第一次出現」的索引
// 錯誤（arr__sz 為 0、不是 4 的倍數、或 > 4096 B）回傳 ~0ULL
u64 bpf_reduce_simd_min_u32(const void *arr, u32 arr__sz);
u64 bpf_reduce_simd_max_u32(const void *arr, u32 arr__sz);

// BPF 端解包（見 reduce_ref.h）
#define REDUCE_VAL(r) ((__u32)(r))
#define REDUCE_IDX(r) ((__u32)((r) >> 32))
```

**設計重點**：

- **一定要回傳索引**：會用到 reduce 的 NF（HeavyKeeper、LRU 淘汰、Space-Saving）都要知道「哪一格」最小才能替換。打包成一個 `u64` 回傳，BPF 端就不用傳 out-pointer，verifier 也比較好過。
- **粗粒度批次 API**：一次呼叫處理整個陣列。這是根據 `popcnt` Phase 1 的發現：逐元素呼叫 kfunc 時，每次跨越 BPF→Kernel 呼叫邊界約 1 ns，加速會被吃光。
- **演算法（兩趟，都向量化）**：
  1. **找值**：用 `_mm256_min_epu32`／`_mm256_max_epu32`、兩個獨立累加器（每輪 16 個元素），再做 3 步水平歸約（`permute2x128` 加兩次 `shuffle_epi32`），`n % 8` 的尾端用純量處理。
  2. **找索引**：把結果 broadcast，用 `cmpeq_epi32` → `movemask_ps` → `tzcnt` 找第一個相符的 lane，找到就提前結束。
- **無號比較**：`_epu32` 系列。單元測試特別放了 `0x7fffffff`／`0x80000000` 交錯的資料，專門抓「誤用有號比較」的錯誤。
- **FPU**：和 eNetSTL 原作（`cmp_alg.h`、`bpf_htss_sig_cmp`）及 `popcnt` 一致，kfunc 內直接使用 AVX2，**沒有**包 `kernel_fpu_begin()/end()`。報告中可列為已知限制。

---

## 2. 檔案結構

```text
reduce_simd/
├── README.md
├── apply.sh                                    # 一鍵套用；可與 popcnt 等其他組員的 patch 共存（任意順序）
├── patches/
│   └── 0001-register-reduce-simd.patch          # module.c：+1 include、+2 kfunc、+2 BTF_ID_FLAGS
├── overlay/src/
│   ├── LKMs/
│   │   ├── eNetSTL/ext_reduce_simd.h            # API 實作本體（獨立標頭檔，減少合併衝突）
│   │   └── exp_lru/                             # Phase 2：Kernel 模式 LRU（lru_{8,16,32,64}.ko）
│   │       ├── Makefile
│   │       ├── lru_lkm_common.h
│   │       └── lru_{8,16,32,64}.c
│   └── bpf_kern/
│       ├── test_reduce_simd/
│       │   ├── reduce_ref.h                     # kfunc 宣告、解包巨集、xorshift 資料產生器
│       │   ├── test_reduce_simd.c               # 層次 1 & 2：單元測試（值 + 索引皆與純量參考比對）
│       │   ├── micro_reduce_ebpf.c              # 層次 3：純 eBPF 單趟 arg-min + noop 底噪
│       │   └── micro_reduce_enetstl.c           # 層次 3：eNetSTL kfunc
│       └── exp_lru/
│           ├── lru_config.h
│           ├── ebpf_lru.c                       # 純量查找 + 純量淘汰
│           ├── enetstl_lru.c                    # find_simd 查找 + reduce_simd 淘汰（另含 find-only 消融版）
│           └── lkm_lru.c                        # Kernel 模式 XDP wrapper
├── configs/
│   ├── micro_reduce_min.conf                    # Phase 1：N = 8,16,32,64,128,256,1024
│   ├── exp_lru.conf                             # Phase 2：3 模式 × W = 8,16,32,64
│   └── exp_lru_ablation.conf                    # Phase 2：eBPF / eNetSTL-findonly / eNetSTL
├── tools/
│   ├── test_reduce_userspace.c                  # 使用者空間正確性測試（20,229 組）+ 粗略速度
│   └── sim_lru_userspace.c                      # LRU 純量版 vs SIMD 版逐狀態等價驗證
└── results/                                     # VM 實測結果放這裡
```

---

## 3. 編譯步驟（套用後於 Docker 容器執行）

```bash
# 1. 套用（建議 popcnt 先、reduce_simd 後；本 apply.sh 兩種順序都可，
#    但 popcnt/apply.sh 只用 git apply --3way，若 module.c 已有未提交的修改會失敗）
./popcnt/apply.sh ./eNetSTL
./reduce_simd/apply.sh ./eNetSTL

# 2. 重編 eNetSTL.ko（build_bench.sh 只在 .ko 不存在時才編，所以要手動重編）
#    再編測試程式與 LRU 實驗（eBPF .o 與 exp_lru LKM）
docker run --rm \
  -v /你的專案路徑/eNetSTL:/root/enetstl \
  -v /你的專案路徑/bench_suite:/root/bench_suite \
  enetstl-dev:v1 /bin/bash -c '
    export PATH="/root/.cargo/bin:$PATH"
    cd /root/enetstl/src/LKMs/eNetSTL && \
      make -C /root/enetstl/linux M=$PWD LLVM=1 KCFLAGS="-Wno-error" KRUSTFLAGS="-A warnings" modules && \
    /root/bench_suite/build_bench.sh /root/enetstl test_reduce_simd exp_lru
  '
```

---

## 4. 驗證與實驗步驟（QEMU/KVM Guest，`-cpu host`）

QEMU 啟動與 9p 掛載同 `popcnt/README_micro.md`，另外加掛 `reduce_simd` 目錄（`mount_tag=reduce_simd`）。

### 層次 1 & 2：模組載入與單元測試
```bash
sudo insmod /mnt/enetstl/src/LKMs/eNetSTL/eNetSTL.ko
# 全過：rx_delta=1 (retval=2) [XDP_PASS]；失敗：retval=0
sudo /mnt/bench_suite/bin/bench_xdp /mnt/enetstl/install/bpf_kern_objs/test_reduce_simd.o 1 1 0
sleep 1 && sudo rmmod eNetSTL
```
測試內容：
1. 3 種資料分布（全範圍隨機、0–15 大量重複、有號陷阱）× 17 種長度 × min／max，「值與索引」都要和純量 eBPF 參考實作完全相同。17 種長度涵蓋純量路徑、單一向量、16 寬主迴圈、額外 8 寬步驟、各種尾長，以及 1024 上限。
2. 極值位在尾端與最後一個 lane。
3. 全部相等時索引必須是 0。
4. 無效長度（0、6 bytes）必須回傳 `~0ULL`。

### 層次 3：單 API 微基準
```bash
sudo taskset -c 1 /mnt/bench_suite/bin/bench_xdp \
  /mnt/enetstl/install/bpf_kern_objs/micro_reduce_ebpf.o 2000000 5 0 xdp_baseline_noop
sudo /mnt/bench_suite/run_bench.sh /mnt/reduce_simd/configs/micro_reduce_min.conf /mnt/enetstl 2000000 5 0
```
- 最小值固定放在**最後一個元素**：純量版本來就要掃完全部，對 SIMD 第二趟（找索引）則是最壞情況，所以這是對 eNetSTL 偏保守的設定。
- 純 eBPF 對照組是「單趟 min + arg-min」迴圈，由 clang `-O2` 決定是否展開（實測 N ≥ 16 時未展開）。

### Phase 2：LRU Flow Cache NF
```bash
sudo /mnt/bench_suite/run_bench.sh /mnt/reduce_simd/configs/exp_lru.conf          /mnt/enetstl 2000000 5 0
sudo /mnt/bench_suite/run_bench.sh /mnt/reduce_simd/configs/exp_lru_ablation.conf /mnt/enetstl 2000000 5 0
```
**NF 設計**：64 組（set）× W 路（way），每路存 16-bit tag 和 32-bit 最後存取時間。
- **命中**：更新時間戳。
- **未命中**：淘汰時間戳最小的那一路（真 LRU），再寫入新的 tag。
- 三種模式的差別：

| 模式 | 查找 | 淘汰 |
| --- | --- | --- |
| eBPF | 純量掃描 | 純量 arg-min |
| eNetSTL-findonly（消融） | `bpf_find_u16_avx`（原有 API） | 純量 arg-min |
| eNetSTL | `bpf_find_u16_avx` | **`bpf_reduce_simd_min_u32`（新 API）** |
| Kernel | `__find_u16_avx` | `reduce_min_u32`（C 直接呼叫，不經 kfunc） |

**流量模擬**：`BPF_PROG_TEST_RUN` 只會重播同一個封包，所以把 per-CPU 時鐘混進雜湊種子，模擬流的變動：`flow_id = clock & LRU_FLOW_MASK`。
- 預設 `LRU_FLOW_MASK = 0xffffffff`：每個封包都是新流，100% 未命中，每包都要淘汰一次，是專門壓測 `reduce_simd` 的情境。
- 改成小的 mask 可以變成高命中率的工作負載。例如 `-DLRU_FLOW_MASK=0x3ff`（1024 條循環流），在 W ≥ 32 時命中率約 99.9%；此時 `reduce_simd` 幾乎不會被呼叫，可以當作「新 API 在什麼工作負載下才有用」的對照組。
- 修改時 eBPF 和 LKM **兩邊都要改**（`lru_config.h` 與 `lru_lkm_common.h`）。

### 繪圖（回到 Host 執行）
```bash
python3 bench_suite/plot_bench.py bench_suite/results/micro_reduce_min_std.csv --config reduce_simd/configs/micro_reduce_min.conf
python3 bench_suite/plot_bench.py bench_suite/results/exp_lru_std.csv          --config reduce_simd/configs/exp_lru.conf
python3 bench_suite/plot_bench.py bench_suite/results/exp_lru_ablation_std.csv --config reduce_simd/configs/exp_lru_ablation.conf
```

---

## 5. 實驗結果（GCP n2-standard-8 / QEMU-KVM Guest，`taskset -c 1`，2M pkts × 5 trials）

**層次 1 & 2 單元測試**：`test_reduce_simd.o` 全部通過（`rx_delta=1 (retval=2) [XDP_PASS]`）。

**層次 3 微基準**（`results_gcp/micro_reduce_min_std.csv`；空程式底噪 `xdp_baseline_noop` = 8.4 ns/pkt）

| N（u32 數） | 純 eBPF（ns/pkt） | eNetSTL（ns/pkt） | 加速 |
| :---: | :---: | :---: | :---: |
| 8 | 11.2 | 12.0 | 0.93× |
| 16 | 30.6 | 13.0 | 2.35× |
| 32 | 46.6 | 15.0 | 3.11× |
| 64 | 104.2 | 18.0 | 5.79× |
| 128 | 164.0 | 26.0 | 6.31× |
| 256 | 334.6 | 37.0 | 9.04× |
| 1024 | 1599.6 | 122.0 | 13.11× |

**Phase 2 LRU Flow Cache，100% miss**（`results_gcp/exp_lru_std.csv`、`exp_lru_ablation_std.csv`）

| W | eBPF | eNetSTL-findonly | eNetSTL | Kernel | eNetSTL vs eBPF |
| :---: | :---: | :---: | :---: | :---: | :---: |
| 8 | 52.2 | 50.0 | 27.2 | 30.8 | 1.92× |
| 16 | 78.0 | 73.0 | 40.2 | 41.0 | 1.94× |
| 32 | 116.2 | 96.8 | 49.0 | 46.0 | 2.37× |
| 64 | 178.2 | 147.2 | 56.0 | 51.0 | 3.18× |

（單位 ns/pkt；eNetSTL-findonly 取自消融實驗，其餘取自三模式實驗；兩次實驗的 eBPF 數值最多相差約 6%（W = 32），消融的倍率以同一次實驗內的 eBPF 為基準計算）

**觀察**：

1. **交叉點在 N = 8～16**：N = 8 時 kfunc 呼叫邊界的固定成本讓 eNetSTL 略慢（0.93×），N ≥ 16 開始大幅領先，N = 1024 達 13×。純 eBPF 隨 N 線性成長（約 1.55 ns/元素），eNetSTL 約 0.11 ns/元素。
2. **消融證明 reduce_simd 是 LRU 的關鍵**：在同一次消融實驗中，只用原有的 `find_simd`，加速僅 1.04～1.22×；加上 `reduce_simd` 後達 1.86～3.22×，且與 Kernel 實作相差不到 10%。瓶頸在淘汰時的 arg-min，而非查找。
3. **環境一致性檢查**：同一台機器上的 Count-min Sketch（`exp5_countmin_std.csv`）重現論文趨勢：純 eBPF 隨 Hash 數線性變慢（32→58 ns），eNetSTL 在 Hash ≥ 4 持平（37 ns）。但在 Intel 上 Hash = 4 時 eNetSTL（37 ns）反而比純 eBPF（30 ns）慢，與 Ryzen 上的結果不同，可作為硬體差異的討論點。

**實作過程遇到的 verifier 問題（可在報告中提）**：

- 單元測試的純量參考迴圈逐圈展開後，分支數超過 verifier 上限（`The sequence of 8193 jumps is too complex`），改用 `bpf_loop()` 解決。
- LRU 在 W ≥ 32 時，clang 認定 `way < W`，把 `& 63` 優化掉，而且在暫存器複本上做邊界檢查，導致 verifier 回報 `unbounded memory access`。用 inline asm（`lru_bound()`）強制保留邊界遮罩後解決。

## 6. 已完成的離線檢查（雲端環境，非我們的 VM）

| 檢查 | 結果 |
| --- | --- |
| `tools/test_reduce_userspace.c`：n = 1…1024 全部長度 × 6 種分布 × min/max、極值位置、無效輸入，gcc 與 clang `-O2 -mavx2 -mbmi` 都測 | **20,229 組全數通過** |
| `tools/sim_lru_userspace.c`：純量 LRU vs SIMD LRU（find + reduce），W = 8/16/32/64 × 4 種 flow mask × 200 萬包 | **16 組 hit/miss 次數與整張表內容完全相同** |
| `patches/0001-register-reduce-simd.patch` 與 `popcnt` 的 patch 先後套用（兩種順序）＋重複執行 | 都能乾淨套用，重複執行會自動略過 |
| 全部 6 個 BPF 程式用 `clang -O2 -target bpf` 編譯（以最小 header stub 取代 vmlinux.h） | 無錯誤、無警告，kfunc relocation 正確 |
| VM 實測 | 已完成，見第 5 節 |

使用者空間粗略速度（雲端共用機器、有雜訊，**只用來確認方向，報告請用 VM 數據**）：n = 8 → 1.2～1.5×，n = 64 → 約 5×，n = 256 → 約 5～8×。
