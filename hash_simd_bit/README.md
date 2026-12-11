# eNetSTL 擴充 API：`hash_simd_bit`（AVX2 多雜湊 + Bloom 位元設定／查詢），以及 Count-min Sketch 與 Bloom Filter 的三模式比較

本資料夾依小組 **方案 1（`patches/` + `overlay/` + `apply.sh`）** 規範整理，補齊 EuroSys '25 論文 Table 2 列出、但開源倉庫（上游 commit `1399664`）未實作的 **`hash_simd_bit`**，並用它完成 **Bloom Filter NF 的 eBPF／eNetSTL／Kernel（LKM）三模式**，和組員已復現的 **Count-min Sketch（exp5）** 放在同一台機器上比較。

- **Phase 1**：API 實作、正確性驗證（使用者空間 + BPF 單元測試）
- **Phase 2**：Bloom Filter NF 三模式（+ 核心內建 `BPF_MAP_TYPE_BLOOM_FILTER` 當參考），insert／lookup-hit／lookup-miss 三種工作負載，加兩組消融與 bitmap 大小掃描
- **Phase 3**：同一台機器重跑 Count-min Sketch，並修正我們在作者 eNetSTL 版 CMS 找到的參數錯誤後再比一次

> ✅ **狀態**：全部實驗已完成（3 輪 × 每組 2M 封包 × 5 trials），單元測試全數通過。
> **測試環境與組員不同**：本資料夾用 **VMware Workstation**（Windows 11 host，Intel Core Ultra 7 255H），Guest 是 **Ubuntu 22.04 Cloud Image + 自編 Linux 6.6（作者 3 個 patch）**，不是 QEMU/KVM。建置腳本在 `vmware/`。請以「同一台機器上的相對倍率」比較，不要直接比 ns。

---

## 0. 一頁結論

| | k = 2 | k = 4 | k = 6 | k = 8 | 一句話 |
| --- | :-: | :-: | :-: | :-: | --- |
| Bloom insert（eNetSTL / eBPF） | 0.53× | 0.77× | 0.95× | **1.24×** | k ≥ 6～8 才划算 |
| Bloom lookup-hit | 0.42× | 0.64× | 0.87× | **1.11×** | k = 8 才贏 |
| Bloom lookup-miss | 0.40× | 0.47× | 0.59× | 0.73× | **永遠輸**：eBPF 平均只算 1.1～1.7 個雜湊就提早結束 |
| 單一 API 微基準 set（無 Bloom 工作負載） | 0.99× | 1.44× | 1.56× | **1.89×** | 只呼叫 API 時 k ≥ 3 就贏（見 5.0b） |
| 單一 API 微基準 test（全 1 bitmap） | 0.84× | 1.48× | 1.91× | **2.45×** | k 個位元一定都讀，沒有提早結束 |
| CMS（作者原呼叫） | 1.61×* | 0.78× | 1.19× | 1.37× | 原呼叫只更新 k/4 列，偏袒 eNetSTL |
| CMS（修正 `column_shift`） | 1.51×* | 0.71× | 0.98× | 1.11× | 修正後和 Bloom lookup-hit 幾乎重疊 |

\* CMS k = 2 三種模式都改用 CRC32C（作者的設定），和 k ≥ 4 的 xxh32 不是同一個雜湊。

1. **eNetSTL 的成本幾乎是固定的（約 30 ns），eBPF 隨 k 線性成長**，所以交叉點只由「eBPF 每多一個雜湊要幾 ns」與「kfunc 固定成本」決定。在這台機器上，insert 交叉點約 k ≈ 6、lookup-hit 約 k ≈ 7～8。
2. **SIMD「一律算 8 個雜湊」和 Bloom 查詢的「提早結束」衝突**：miss 時 eBPF 平均只算 1.1～1.7 個雜湊（離線量測，見 5.0），所以在 k ≤ 8 的範圍 eNetSTL 從來沒有贏過。CMS 的計數一定要更新 k 列，沒有這個問題 — 這是 CMS 的加速不能直接推論到 Bloom 的主要原因。
3. **我們的融合版 test 用了 AVX2 gather，反而是負擔**：同樣在 kfunc 內，改成純量讀 k 個 word + 提早結束（`bpf_hash_simd_bit_test_scalar`）在 k = 2 快 7 ns（30.8 → 23.5 ns），k = 8 也快 1.7 ns。建議以 scalar 版當 lookup 的預設實作。
4. **作者 eNetSTL 版 CMS 有參數錯誤**：`bpf_hash_smid_cnt_u32(..., column_shift = 8)` 但表只有 64 欄，kfunc 實際只更新 `k/4` 列（k = 4/6/8 → 1/1/2 列）。修正後 eNetSTL 的 CMS 慢 1.5～4.7 ns，加速從 1.37× 降到 1.11×（k = 8），k = 6 從 1.19× 變成 0.98×。組員「eNetSTL 比 LKM 還快」的現象至少有一部分來自少做的工作。

![speedup](results/combined/speedup_cms_vs_bloom.png)

---

## 1. 新增 kfunc API 規格

```c
// buf      : 13-byte packed 5-tuple（與 bpf_hash_smid_cnt_u32 相同型別）
// bitmap   : u32 位元陣列；bitmap__sz 是 bytes，必須是 2 的冪次，4 B ～ 1 MiB
// hash_num : k，1～8
// 第 i 個雜湊 = xxh32(buf, 13, seed[i])，seed 與 exp5 / SEEDS_VEC 相同；位置 = hash & (bits - 1)

// 設定 k 個位元；回傳「原本是 0、這次被設成 1」的位元數（0 表示這個 key 可能已存在）
u32 bpf_hash_simd_bit_set (const struct pkt_5tuple *buf, void *bitmap,       u32 bitmap__sz, u32 hash_num);
// 查詢：1 = k 個位元都是 1（可能存在），0 = 一定不存在（AVX2 gather，無提早結束）
u32 bpf_hash_simd_bit_test(const struct pkt_5tuple *buf, const void *bitmap, u32 bitmap__sz, u32 hash_num);
// 查詢（v2，建議）：同上，但 k 個 word 用純量讀取、遇到 0 立刻結束（不用 gather）
u32 bpf_hash_simd_bit_test_scalar(const struct pkt_5tuple *buf, const void *bitmap, u32 bitmap__sz, u32 hash_num);
// 參數錯誤（k = 0 或 > 8、大小不是 2 的冪次或超出範圍）時以上三個都回傳 ~0U

// 消融用：只回傳 8 個 SIMD 雜湊（out__sz >= 32），位元運算留在 BPF 端
int bpf_hash_simd_u32x8(const struct pkt_5tuple *buf, void *out, u32 out__sz);
```

**設計重點**：

- **一次呼叫做完整個 key**：8 個 xxh32 雜湊（重用 `xxh32_avx2_pkt5` + `SEEDS_VEC`）→ 向量 `and/srli/sllv` 算出 8 個 (word, mask) → set 用純量 OR 寫回（AVX2 沒有 scatter）、test 用 `_mm256_mask_i32gather_epi32` 一次讀 k 個 word + `cmpeq` + `movemask`。粗粒度 API 的理由和 `reduce_simd` 相同：每次跨 BPF→kfunc 邊界都有固定成本。
- **與 eBPF／Kernel 版逐位元相同**：雜湊、seed、位置公式完全一樣，所以三種模式設定的是同一組位元，誤判的也是同一批 key（單元測試逐 key 比對）。
- **標準（非分割）Bloom**：一條 2^s 位元的陣列，k 個雜湊共用。和 CMS「每個雜湊一列」不同。
- **Kernel 模式直接呼叫同一份 inline 函式**（`ext_hash_simd_bit.h`），只是不經過 kfunc，作為「沒有 BPF 邊界」的上限。
- **FPU**：和 eNetSTL 原作（`hash_alg_post.h`、`cmp_alg.h`）及 `popcnt`／`reduce_simd` 一致，kfunc 內直接用 AVX2，**沒有**包 `kernel_fpu_begin()/end()`。報告中可列為已知限制。

---

## 2. 檔案結構

```text
hash_simd_bit/
├── README.md
├── apply.sh                                   # 一鍵套用；可與 popcnt、reduce_simd 共存（任意順序、可重複執行）
├── patches/
│   └── 0001-register-hash-simd-bit.patch      # module.c：+1 include、+4 kfunc、+4 BTF_ID_FLAGS（不碰其他組員改的行）
├── overlay/src/
│   ├── LKMs/
│   │   ├── eNetSTL/ext_hash_simd_bit.h        # API 實作本體
│   │   └── exp_bloom/                         # Kernel 模式 Bloom（bf_{2,4,6,8}.ko，static custom map）
│   │       ├── Makefile
│   │       ├── bf_lkm_common.h
│   │       └── bf_{2,4,6,8}.c
│   └── bpf_kern/
│       ├── test_hash_simd_bit/test_hash_simd_bit.c   # BPF 單元測試（kfunc vs 純量 eBPF 參考）
│       ├── test_hash_simd_bit/micro_hsb{.h,_ebpf.c,_enetstl.c}  # 單一 API 微基準（set／test，k = 1～8）
│       ├── exp_bloom/
│       │   ├── bf_config.h                    # 共用：bitmap、工作負載、BF_DEFINE_PROGS 產生 ins/hit/miss 程式
│       │   ├── ebpf_bf.c                      # 純 eBPF：k 次純量 xxh32，查詢提早結束
│       │   ├── enetstl_bf.c                   # eNetSTL：融合 kfunc；另含 scalartest、hashonly 兩個消融版本
│       │   ├── lkm_bf.c                       # Kernel 模式 XDP wrapper（bpf_map_update/lookup_elem）
│       │   └── builtin_bf.c                   # 參考：核心內建 BPF_MAP_TYPE_BLOOM_FILTER
│       └── exp5fix/enetstl_sk_cm_fix_{4,6,8}.c       # 作者 eNetSTL CMS 只改 column_shift 8 → 6
├── configs/
│   ├── exp_bloom_{ins,hit,miss}.conf          # 5 模式 × k = 2,4,6,8（m = 2^16）
│   ├── exp_bloom_msweep_{ins,hit,miss}.conf   # eBPF vs eNetSTL，k = 8，m = 2^12～2^23
│   ├── exp_bloom_testvariant_{hit,miss}.conf  # 消融：gather vs scalar test vs hash-only
│   ├── exp5_countmin_fix.conf                 # CMS：eBPF / eNetSTL（原）/ eNetSTL-fix / Kernel
│   └── micro_hsb_{set,test}.conf              # 單一 API 微基準：eBPF vs eNetSTL，k = 1～8
├── tools/
│   ├── test_bf_userspace.c                    # 使用者空間逐位元驗證（2,386 萬次比對）+ 誤判率／探測次數
│   └── analyze.py                             # 彙整 3 輪、畫圖（呼叫 bench_suite/plot_bench.py）、產生 summary.md
├── vmware/                                    # VMware 版環境建置與執行腳本（見第 3 節）
└── results/
    ├── round{1,2,3}/                          # 每輪原始 CSV、log、env.txt、unit_test.log
    ├── micro_round{1,2,3}/                    # 微基準的 3 輪（2026-12-11 補跑，同一台 VM、同一個核心）
    ├── combined/                              # 3 輪平均的 CSV 與圖
    └── summary.md                             # 全部表格（README 的數字來源）
```

---

## 3. 環境建置（VMware Workstation + Ubuntu 22.04 Cloud Image + Linux 6.6）

組員的 `reduce_simd/gcp/` 是「Host 上 QEMU `-kernel` 直接開 bzImage」。VMware 不能這樣開機，所以改成 **在 Guest 內用作者容器編 6.6，裝進 Guest 自己的 /boot，GRUB 預設開 6.6**：

| 順序 | 在哪裡 | 指令 | 時間 |
| --- | --- | --- | --- |
| 0 | Windows host | `vmware\00_create_vm.ps1`：下載 jammy cloud image `.vmdk`（核對 SHA256）→ `vmware-vdiskmanager` 轉檔並擴到 80 GB → `mkseed.py` 做 cloud-init NoCloud ISO（ubuntu／ubuntu + SSH 金鑰）→ 8 vCPU／12 GB 開機 | 5 分 |
| 1 | Guest（5.15） | 把本 repo 複製到 `~/work/CountMin_BloomFilter` 後 `bash vmware/10_setup.sh`：裝 docker、建 `enetstl-dev:v1`、clone eNetSTL `1399664`、下載 6.6 並套作者 3 個 patch | 15 分 |
| 2 | Guest（5.15） | `bash vmware/20_build_kernel.sh` → `sudo reboot` | 15～20 分 |
| 3 | Guest（6.6） | `bash vmware/40_build.sh`：套用 hash_simd_bit、編 eNetSTL.ko、BPF 物件、LKM | 3 分 |
| 4 | Guest（6.6） | `sudo bash vmware/60_run_all.sh round1`（我們跑了 round1～3） | 每輪約 6 分 |
| 5 | 任一台有 Python 的機器 | `python3 hash_simd_bit/tools/analyze.py hash_simd_bit/results` | 1 分 |

`20_build_kernel.sh` 比 GCP 版多開的選項與原因：

- `VMXNET3`、`SATA_AHCI`、`VMW_PVSCSI`、`VMWARE_VMCI`：VMware 的網卡與磁碟要 built-in，否則開不了機。
- `OVERLAY_FS`、cgroup／namespace 一組、**`CGROUP_BPF`**：讓 docker 在 6.6 下也能用（編 BPF 程式要用作者容器）。少了 `CGROUP_BPF` 時 `docker run` 會失敗：`bpf_prog_query(BPF_CGROUP_DEVICE) failed: invalid argument`（我們第一次就踩到）。
- `SQUASHFS`、`BLK_DEV_LOOP`：snap 才不會拖慢開機。
- work tree 在容器內掛在**同一路徑**（`-v $W:$W`），所以 `/lib/modules/6.6.0/build` 在 Guest 上也是有效的 build tree。

其他實際遇到的問題：

1. Cloud image 沒有 VMware Tools，`vmrun getGuestIPAddress` 不能用 → 從 `C:\ProgramData\VMware\vmnetdhcp.leases` 找 hostname `enetstl-bloom`。5.15 與 6.6 的 DHCP client-id 不同會拿到不同 IP，netplan 加 `dhcp-identifier: mac` 後固定。
2. 在 Windows clone 的 repo 是 CRLF（`core.autocrlf`），複製進 Guest 後 `build_bench.sh` 直接壞掉（`$'\r': command not found`），要先轉 LF。
3. Guest 是 8 vCPU，量測一律 `taskset -c 1`；Host 是混合架構（P／E core），VMware 不保證 vCPU 1 一直在同一種核心上，見第 7 節限制。

---

## 4. 實驗設計

**共用設定**：`bench_suite/bench_xdp`（`BPF_PROG_TEST_RUN`，64-byte TCP 封包），`taskset -c 1`，每組 2,000,000 封包 × 5 trials，取 `kern_avg`；整套跑 **3 輪**（每輪重新載入程式與模組），表中數字是 3 輪平均，± 是**輪與輪之間**的標準差（比單輪內 5 trials 的標準差更保守）。

**工作負載**（`BPF_PROG_TEST_RUN` 只會重播同一個封包，所以在程式內改 key，三種模式完全相同）：key = 解析出的 5-tuple，`src_ip` 換成 per-CPU 流編號。

| 工作負載 | 流編號 | 說明 |
| --- | --- | --- |
| ins | `counter++` | 每個封包插入一個新 key |
| hit | `counter++ % n` | 先（lazy init，`bpf_loop`）插入 0..n-1，之後 100% 命中；有任何漏判就 `XDP_ABORTED`，`bench_xdp` 會警告 |
| miss | `0x80000000 \| counter++` | 同樣先插入 n 個，再查從未插入的 key；只有誤判會回 1 |

m = 2^16 位元（8 KiB），n = m / 16 = 4096（每個 key 16 位元）。

**模式**：

| 模式 | 雜湊 | 位元運算 | 呼叫方式 |
| --- | --- | --- | --- |
| eBPF | k 次純量 xxh32 | 純量；查詢遇到 0 立刻結束 | — |
| eNetSTL | 8 lane AVX2（一律 8 個） | set：純量 OR；test：AVX2 gather，無提早結束 | 1 次 kfunc |
| eNetSTL-scalartest（消融） | 同上 | test：純量讀取 + 提早結束 | 1 次 kfunc |
| eNetSTL-hashonly（消融） | 同上 | 回到 BPF 端做（同 eBPF，提早結束） | 1 次 kfunc + BPF 迴圈 |
| Kernel | 同 eNetSTL（同一份 inline 函式） | 同 eNetSTL | `bpf_map_update/lookup_elem` → static custom map → 模組 |
| BPF-bloom-map（參考） | jhash2 + 隨機 seed | 原子 `set_bit`／`test_bit`，提早結束 | `bpf_map_push/peek_elem` helper |

公平性備註：BPF-bloom-map 的雜湊與位元陣列不同（誤判的 key 也不同），而且是共享、原子操作的 map，只能當「現成方案」參考；`max_entries` 依 kernel 公式選成每個 k 都剛好是 2^16 位元。CMS 的設定完全沿用組員（`exp5` 原始碼與 `bench_suite/configs/exp5_countmin.conf`）。

---

## 5. 實驗結果（VMware／Linux 6.6，Intel Core Ultra 7 255H，3 輪平均，ns/pkt）

完整表格（含 Mpps）在 `results/summary.md`，每張圖在 `results/combined/`。

### 5.0 正確性

| 檢查 | 結果 |
| --- | --- |
| `tools/test_bf_userspace.c`：k = 1～8 × m = 2^5～2^23 × 隨機 key，`set` 回傳值、整張 bitmap、`test`／`test_scalar` 與純量 xxh32 參考逐一比對，含無效參數 | **23,860,853 次比對全數通過** |
| `test_hash_simd_bit.o`（VM 內、真正的 kfunc）：4096 個 key 的 8 個雜湊 = eBPF `xxh32`；k = 1～8 各插入 256 個 key，回傳值與 bitmap 和 eBPF 參考完全相同；插入過的全部查得到；768 個未插入 key 的答案和參考相同（兩種 test 都測）；無效參數回 `~0U` | **PASS**（`retval=2`；`bench_xdp` 的 warmup 讓它連跑 10,001 次，每輪都過） |
| 3 輪 × 所有 hit 程式 | 無任何 `rx_delta != repeat` 警告 → 沒有漏判 |

benchmark 工作負載的誤判率與 eBPF 提早結束的平均探測次數（`tools/test_bf_userspace.c` 用與 BPF 完全相同的 key 離線計算）：

| k | bitmap 填滿率 | 誤判率（實測） | 理論 (1-e^{-kn/m})^k | eBPF miss 平均算幾個雜湊 |
| :-: | :-: | :-: | :-: | :-: |
| 2 | 0.118 | 1.401 % | 1.381 % | 1.12 |
| 4 | 0.221 | 0.235 % | 0.239 % | 1.28 |
| 6 | 0.313 | 0.091 % | 0.094 % | 1.45 |
| 8 | 0.393 | 0.057 % | 0.057 % | 1.65 |

### 5.0b 單一 API 微基準（和 popcnt／reduce_simd Phase 1 相同的做法）

只量 API 本身，不含 Bloom 的工作負載：key 是固定的 5-tuple，`src_ip` 每個封包換一個；bitmap 2^16 位元（8 KiB，在 L1 內）；不解析封包。

- `set_kK`：算 k 個雜湊並設定 k 個位元（eBPF：k 次純量 xxh32 + OR；eNetSTL：`bpf_hash_simd_bit_set`）
- `test_kK`：在**全部是 1** 的 bitmap 上測試 k 個位元，所以 k 個位元一定都會讀，不會提早結束（eNetSTL：`bpf_hash_simd_bit_test`，gather 版）

`configs/micro_hsb_{set,test}.conf`，2026-12-11 補跑 3 輪（`results/micro_round{1,2,3}`），± 是輪間標準差：

| k | set eBPF | set eNetSTL | set 加速 | test eBPF | test eNetSTL | test 加速 |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| 1 | 8.1 ± 0.1 | 10.4 ± 0.6 | 0.78× | 7.3 ± 0.2 | 12.5 ± 0.5 | 0.59× |
| 2 | 11.1 ± 0.2 | 11.2 ± 0.5 | 0.99× | 10.3 ± 0.2 | 12.3 ± 0.1 | 0.84× |
| 3 | 17.2 ± 0.5 | 13.0 ± 2.3 | 1.32× | 14.1 ± 0.1 | 12.5 ± 0.1 | 1.12× |
| 4 | 20.2 ± 0.6 | 14.0 ± 3.1 | 1.44× | 18.4 ± 0.9 | 12.4 ± 0.3 | 1.48× |
| 5 | 24.0 ± 0.6 | 13.2 ± 0.7 | 1.82× | 21.5 ± 0.3 | 13.0 ± 0.7 | 1.66× |
| 6 | 26.5 ± 0.6 | 17.0 ± 4.5 | 1.56× | 24.3 ± 0.4 | 12.7 ± 0.3 | 1.91× |
| 7 | 31.1 ± 0.8 | 16.7 ± 2.1 | 1.86× | 27.9 ± 0.6 | 12.7 ± 0.8 | 2.19× |
| 8 | 34.3 ± 0.6 | 18.2 ± 1.4 | **1.89×** | 31.7 ± 0.5 | 12.9 ± 0.1 | **2.45×** |

- eBPF 每多一個雜湊約 +3.5 ns；eNetSTL 一次算 8 個 lane，test 幾乎固定在 12.5 ns，所以 **k ≥ 3 就贏**。
- set 的 eNetSTL 有幾格輪間差異較大（k = 4、6 的 ± 3～4.5 ns），趨勢不變。
- **未解釋的差距**：Bloom NF（5.1）中 eNetSTL 約 30 ns，比微基準多約 17 ns；eBPF 只多約 2 ns（insert k = 8：36.5 vs 34.3 ns）。兩者的差別是 NF 有解析封包、bitmap map 的 value 是 1 MiB、key 是 packed 結構，哪一項造成這 17 ns **尚未查明**。所以 NF 的交叉點（k ≈ 6～8）比微基準（k ≈ 3）晚。

### 5.1 Bloom Filter：三模式 + 參考

**insert**（`exp_bloom_ins`）

| k | eBPF | eNetSTL | Kernel | BPF-bloom-map | eNetSTL-hashonly | eNetSTL vs eBPF | Kernel vs eBPF |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| 2 | 13.6 ± 0.9 | 25.5 ± 2.1 | 24.2 ± 0.9 | 25.9 ± 0.8 | 25.3 ± 1.1 | 0.53× | 0.56× |
| 4 | 21.1 ± 1.3 | 27.3 ± 4.4 | 22.8 ± 0.2 | 38.3 ± 0.9 | 25.7 ± 0.8 | 0.77× | 0.92× |
| 6 | 29.1 ± 1.1 | 30.7 ± 2.4 | 25.1 ± 1.5 | 50.7 ± 0.6 | 28.8 ± 1.6 | 0.95× | 1.16× |
| 8 | 36.5 ± 0.8 | 29.5 ± 0.3 | 25.9 ± 1.8 | 61.1 ± 0.8 | 30.4 ± 1.4 | **1.24×** | **1.41×** |

**lookup，100 % hit**（`exp_bloom_hit`）

| k | eBPF | eNetSTL | Kernel | BPF-bloom-map | eNetSTL-hashonly | eNetSTL vs eBPF | Kernel vs eBPF |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| 2 | 12.3 ± 0.4 | 29.5 ± 0.3 | 28.4 ± 0.5 | 20.8 ± 0.3 | 22.8 ± 0.2 | 0.42× | 0.43× |
| 4 | 19.5 ± 0.9 | 30.5 ± 0.5 | 28.8 ± 1.2 | 29.5 ± 1.7 | 24.9 ± 1.3 | 0.64× | 0.68× |
| 6 | 26.6 ± 1.0 | 30.5 ± 1.2 | 30.1 ± 0.6 | 38.1 ± 1.6 | 27.6 ± 0.9 | 0.87× | 0.88× |
| 8 | 33.3 ± 1.0 | 29.9 ± 0.5 | 28.9 ± 0.8 | 48.5 ± 1.5 | 27.4 ± 0.2 | **1.11×** | **1.15×** |

**lookup，miss**（`exp_bloom_miss`）

| k | eBPF | eNetSTL | Kernel | BPF-bloom-map | eNetSTL-hashonly | eNetSTL vs eBPF | Kernel vs eBPF |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| 2 | 11.9 ± 0.3 | 29.9 ± 0.3 | 28.9 ± 0.5 | 19.9 ± 0.5 | 24.5 ± 0.9 | 0.40× | 0.41× |
| 4 | 14.3 ± 0.1 | 30.8 ± 0.8 | 28.7 ± 0.2 | 22.4 ± 1.2 | 26.2 ± 0.2 | 0.47× | 0.50× |
| 6 | 18.3 ± 0.8 | 30.9 ± 1.0 | 30.1 ± 1.0 | 25.3 ± 0.6 | 28.2 ± 0.7 | 0.59× | 0.61× |
| 8 | 22.2 ± 0.7 | 30.5 ± 0.7 | 28.0 ± 1.2 | 28.3 ± 0.7 | 30.7 ± 1.6 | 0.73× | 0.79× |

![bloom hit](results/combined/exp_bloom_hit_std_comparison.png)

（insert、miss 的圖：`results/combined/exp_bloom_ins_std_comparison.png`、`exp_bloom_miss_std_comparison.png`）

### 5.2 消融：gather 還是 scalar？雜湊還是位元運算？

（`exp_bloom_testvariant_{hit,miss}`，同一次實驗內比較）

| k | hit：eBPF | hit：eNetSTL（gather） | hit：scalartest | hit：hashonly | miss：eBPF | miss：eNetSTL（gather） | miss：scalartest | miss：hashonly |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| 2 | 12.2 | 30.8 | **23.5** | 23.4 | 11.5 | 30.8 | **23.9** | 24.0 |
| 4 | 19.5 | 30.7 | **23.3** | 24.1 | 14.7 | 31.9 | **25.6** | 26.7 |
| 6 | 26.3 | 30.4 | **27.1** | 27.8 | 18.8 | 31.1 | **27.6** | 27.8 |
| 8 | 34.1 | 29.9 | **28.2** | 27.0 | 22.2 | 30.8 | **30.1** | 31.2 |

- **gather 約貴 7 ns**（k = 2～4），k 越大差距越小（k = 8 剩 1.7 ns）。在只需要讀 2～8 個零散 word 的情況，AVX2 gather 的固定延遲大於它省下的 load。
- **scalartest ≈ hashonly**：只要位元測試是純量 + 提早結束，把它放在 kfunc 內或 BPF 內差不多；eNetSTL 帶來的好處**幾乎全部來自 8 lane 雜湊**，位元運算本身不需要 SIMD。
- 即使換成 scalar 版，miss 仍然輸 eBPF（k = 8：30.1 vs 22.2 ns）：瓶頸是「一律算 8 個雜湊」本身。要在 miss 也贏，需要「先算 1～2 個、不夠再算其餘」的分段 API，或更大的 k（論文情境的 k 常見 4～8）。

### 5.3 bitmap 大小掃描（k = 8；`exp_bloom_msweep_*`）

| log2(m) | 大小 | ins eBPF | ins eNetSTL | hit eBPF | hit eNetSTL | miss eBPF | miss eNetSTL |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| 12 | 512 B | 36.0 | 29.7 (1.21×) | 32.3 | 30.3 (1.07×) | 22.8 | 31.5 (0.72×) |
| 16 | 8 KiB | 36.1 | 29.3 (1.23×) | 32.9 | 30.6 (1.08×) | 22.1 | 31.0 (0.71×) |
| 18 | 32 KiB | 37.9 | 32.2 (1.18×) | 35.2 | 31.8 (1.11×) | 23.6 | 31.5 (0.75×) |
| 20 | 128 KiB | 37.3 | 32.7 (1.14×) | 34.1 | 32.6 (1.04×) | 23.5 | 34.3 (0.68×) |
| 23 | 1 MiB | 42.0 | 39.3 (1.07×) | 39.1 | 38.8 (1.01×) | 25.5 | 37.7 (0.67×) |

bitmap 超出 L1（48 KiB）後，兩邊都多了 cache miss 的成本；eNetSTL 的優勢（省下的是雜湊的計算）被記憶體存取稀釋，1 MiB 時 hit 幾乎打平。miss 時 eBPF 只碰 1～2 個 word，受影響也最小。

### 5.4 Count-min Sketch：同一台機器重跑 + 修正

**組員的 `exp5_countmin.conf` 原樣重跑**（環境一致性檢查）

| k | eBPF | eNetSTL | Kernel | eNetSTL vs eBPF | 組員（QEMU, Ryzen 5800H） |
| :-: | :-: | :-: | :-: | :-: | :-: |
| 2 | 20.5 ± 0.8 | 12.7 ± 0.1 | 11.5 ± 0.1 | 1.61× | 1.51× |
| 4 | 16.2 ± 0.2 | 20.7 ± 0.5 | 22.5 ± 0.6 | **0.78×** | 1.29× |
| 6 | 25.6 ± 0.9 | 21.5 ± 1.2 | 23.4 ± 1.2 | 1.19× | 1.70× |
| 8 | 31.0 ± 1.3 | 22.7 ± 1.0 | 23.3 ± 0.6 | 1.37× | 1.91× |

趨勢相同（eBPF 隨 k 變慢、eNetSTL 從 k = 4 起持平），但在 Intel 上 k = 4 時 eNetSTL 比 eBPF 慢 — 和組員在 GCP Intel 上的 `reduce_simd` 觀察（`reduce_simd/README.md` 5.3）一致，是硬體差異的討論點。

**我們找到的問題**：作者 `src/bpf_kern/exp5/enetstl_sk_cm_{4,6,8}.c` 呼叫

```c
bpf_hash_smid_cnt_u32(element, cm, sizeof(*cm), 8);   // "COLUNM_SHIT 8"
```

但 `sk_config.h` 的 `COLUMNS = 64`（shift 應為 6）。`hash_smid_cnt_u32` 用 `hash_num = size >> column_shift >> 2` 推回列數：`k × 64 × 4 >> 8 >> 2 = k / 4`，所以 **k = 4、6、8 實際只更新 1、1、2 列**（而且每列被當成 256 欄）。eBPF 與 Kernel 版都確實更新 k 列。`exp5fix/` 只把 8 改成 6（其他一字不改）：

| k | eBPF | eNetSTL（原） | **eNetSTL-fix** | Kernel | 原 vs eBPF | **fix vs eBPF** |
| :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| 4 | 16.5 ± 0.3 | 21.8 ± 0.7 | 23.3 ± 0.5 | 22.8 ± 1.4 | 0.76× | 0.71× |
| 6 | 25.5 ± 1.0 | 21.3 ± 1.1 | 26.0 ± 0.8 | 22.3 ± 0.3 | 1.20× | **0.98×** |
| 8 | 30.5 ± 0.8 | 23.1 ± 0.3 | 27.5 ± 1.2 | 24.4 ± 0.9 | 1.32× | **1.11×** |

修正後 eNetSTL 慢 1.5～4.7 ns，而且**變得比 Kernel 慢**（k = 6、8）。組員報告中「Hash = 2/4/6 時 eNetSTL 略快於 Kernel」的解釋（kfunc 直接 call）可能需要改寫：至少 k = 4/6/8 的差距可由少做的計數更新解釋（k = 2 走 CRC32C、不受影響）。

### 5.5 CMS vs Bloom：SIMD 元件的好處能不能延伸？

把「eNetSTL ／ eBPF」放在同一張圖（第 0 節）：

- **修正後的 CMS ≈ Bloom lookup-hit**：兩者都必須看完 k 個位置，加速曲線幾乎重疊（k = 8：1.11× vs 1.11×）。也就是說，**在「k 個位置都要碰」的操作上，hash_simd_bit 拿到和 hash_smid_cnt_u32 一樣的好處**。
- **Bloom insert 比 CMS 稍好**（k = 8：1.24×）：設位元比加計數便宜，SIMD 省下的雜湊佔比更高。
- **Bloom lookup-miss 是 CMS 沒有的情境**，也是 SIMD 的弱點：計數一定要更新 k 列，集合查詢卻可以提早結束。所以 CMS 的 1.3～1.9× **不能**直接當成 Bloom 的預期，尤其在 miss 為主的工作負載（例如黑名單過濾，大部分封包不在名單內）。

---

## 6. 觀察與結論

1. **hash_simd_bit 正確且可用**：與 eBPF 版逐位元相同，三種模式誤判的是同一批 key，誤判率符合理論。
2. **何時用 eNetSTL**：k ≥ 8（insert 為 k ≥ 6），且 bitmap 在 L1／L2 內、工作負載以 insert 或 hit 為主時有 1.1～1.24× 的加速；k 小或 miss 為主時純 eBPF 反而快（最多 2.5×）。
3. **API 設計教訓**：(a) 不要為了「全向量化」用 gather 讀少量零散資料；(b) 「一次算 8 個」的批次 API 對可提早結束的演算法不友善，可考慮分段（先回傳前 2 個雜湊的結果）或由呼叫端給 k 的上限讓 kfunc 只算需要的 lane（但 xxh32 的 AVX2 版本 8 lane 成本一樣，真正能省的只有後處理）。
4. **Kernel（LKM）模式不一定是上限**：Kernel 和 eNetSTL 跑的是同一份 inline 函式，差距在 ±2 ns 內；LKM 經過 `bpf_map_*_elem` → static custom map 的呼叫，成本和 kfunc 呼叫相近。
5. **內建 `BPF_MAP_TYPE_BLOOM_FILTER` 在 k 大時最慢**（k = 8 insert 61 ns）：每個雜湊都是一次 jhash2 + 原子 `set_bit`；但 k = 2 的查詢它比我們的 eNetSTL 版快（20.8 vs 29.5 ns）。

---

## 7. 限制與不嚴謹之處

- **VMware、混合架構 CPU**：Host 是 Core Ultra 7 255H（P／E／LP-E core），`taskset -c 1` 只固定 Guest 的 vCPU，不保證 Host 把它排在同一種核心；3 輪間的標準差多在 1 ns 內，但有幾格到 2～4 ns（例如 insert k = 4 的 eNetSTL ± 4.4）。小於約 2 ns 的差異不應下結論。沒有做顯著性檢定。
- **`kern_avg` 是整數 ns**：`BPF_PROG_TEST_RUN` 回傳的 duration 是整數（截斷），5 trials 平均才有小數。
- **只有單一封包重播**：key 在程式內改，所以封包解析、map lookup 等都相同；但沒有真實流量的 cache 行為。
- **工作負載是極端情境**：100 % hit 或 ~100 % miss，真實情況介於中間；ins 會讓 bitmap 逐漸填滿（不影響 set 的成本，但不是真實使用方式）。
- **Kernel 模式沒有 m 掃描**（模組內固定 2^16）；BPF-bloom-map 的雜湊、原子性都不同，只能當參考。
- **AVX2 未包 `kernel_fpu_begin()/end()`**：與作者及其他組員一致，但在一般核心上這是不安全的（可能破壞使用者行程的 YMM 暫存器）。
- **CMS 修正版只改了 BPF 呼叫端**，沒有修改作者的 `hash_smid_cnt_u32`；k = 2 的 CMS 走 CRC32C，不在修正範圍。
- 消融的 scalartest 版是在看到主要結果後才加的；主要表格的 eNetSTL 仍是 gather 版（兩者都有完整數據）。
- 單一 API 微基準是之後（2026-12-11）才補跑的，和 NF 不是同一次開機量測；微基準與 NF 中 eNetSTL 相差約 17 ns 的原因尚未查明（見 5.0b）。

---

## 8. 實作過程遇到的問題（可在報告中提）

| 問題 | 原因 | 解法 |
| --- | --- | --- |
| 單元測試物件載入失敗：`.rodata ... Invalid offset`（BTF） | clang 14 把 `static` 常數陣列和 `bpf_printk` 字串一起放 `.rodata` 時 BTF offset 錯誤 | seed 陣列改成非 `static` 全域變數 |
| `bpf_loop` 回 `R3 type=map_value expected=fp` | 6.6 的 `bpf_loop` ctx 只能是 stack 指標 | callback 內自己 `bpf_map_lookup_elem` |
| `invalid access to map value ... off=33554440` | clang 先比較過 `k <= 8`，但 verifier 在暫存器搬移後失去上界 | 索引改成 `k & 15`（陣列開 16 格） |
| docker 在 6.6 無法啟動容器 | 少 `CONFIG_CGROUP_BPF`（cgroup v2 的 device 控制用 BPF） | 開回 5.15 重編（已寫進 `20_build_kernel.sh`） |
| `build_bench.sh: $'\r': command not found` | Windows clone 是 CRLF | Guest 內轉 LF |

---

## 9. 重現指令（已在 Guest 內套用 hash_simd_bit 之後）

```bash
# 單元測試（retval=2 為通過）
sudo insmod ~/work/eNetSTL/src/LKMs/eNetSTL/eNetSTL.ko
sudo ~/work/CountMin_BloomFilter/bench_suite/bin/bench_xdp \
     ~/work/eNetSTL/install/bpf_kern_objs/test_hash_simd_bit.o 1 1 0 xdp_test_hsb
sudo rmmod eNetSTL

# 單一實驗
sudo bash bench_suite/run_bench.sh hash_simd_bit/configs/exp_bloom_hit.conf ~/work/eNetSTL 2000000 5 0 1

# 全部（3 輪）＋彙整
for r in round1 round2 round3; do sudo bash hash_simd_bit/vmware/60_run_all.sh $r; done
python3 hash_simd_bit/tools/analyze.py hash_simd_bit/results

# 使用者空間驗證
gcc -O2 -mavx2 -mbmi -I ~/work/eNetSTL/src/LKMs/eNetSTL -I hash_simd_bit/overlay/src/LKMs/eNetSTL \
    hash_simd_bit/tools/test_bf_userspace.c -lm -o /tmp/test_bf && /tmp/test_bf
```
