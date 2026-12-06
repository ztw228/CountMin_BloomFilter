# eNetSTL `hash_simd_comp` 與 d-ary Cuckoo Hash NF：實作與效能實驗報告

- 日期：2026-12-06
- 上游基準：eNetSTL commit `1399664`
- 平台：VMware VM、AMD Ryzen 7 7445HS（2 vCPU）、Linux 7.0.0-38-generic（與 Bloom 報告相同，環境見 `results/env.txt`）
- 所有數字皆可追溯到 `results/` 中的原始檔；表格由 `cuckoo/analyze_cuckoo.py` 產生（`results/tables.md`）
- 姊妹實驗：`hash_simd_bit` 與 Bloom filter（同一套量測方法；FPU 保護、SRSO 等環境因素的說明以該報告為準）。

> **聲明**：`hash_simd_comp` **為本實驗依論文描述自行實作**。論文 EuroSys'25 Table 2 只列出 API 名稱（「Shared behavior 2」，用途是 *comparing after hashing [27]*，也就是 d-ary Cuckoo），沒有給介面、資料布局或實作，上游 repo 也沒有對應程式碼。下面的表格布局、回傳值和插入協定都是本實驗的設計。

---

## 資料夾結構

本資料夾是自給自足的：實作、實驗程式、原始結果、圖和這份報告都在這裡，不依賴 repo 其他位置的檔案（只需要系統上的 kernel headers、clang、libbpf）。所有路徑都相對於本資料夾。

```
hash_simd_comp/
├── README.md                     ← 本報告
├── api/
│   ├── enetstl_hash_simd_comp/   ← API 本體（獨立 kernel module + 單元測試）
│   │   ├── hash_simd_comp_defs.h     表格布局、HSC_ARG、回傳值、seed（BPF/kernel/user 共用）
│   │   ├── hash_simd_comp_core.h     hsc_run()：參數檢查、純量路徑、SIMD 路徑、比對、占用
│   │   ├── hsc_avx2.c                唯一用 -mavx2 編譯的檔案：雜湊 + gather + 比較
│   │   ├── module.c                  kfunc 註冊（bench kfunc 需 expose_bench=1）
│   │   ├── enetstl_hash_simd_comp.h  給 BPF 程式的宣告與插入協定範例
│   │   ├── Makefile
│   │   └── test/test_hash_simd_comp.c 單元測試 T1–T6、--bench、--load-csv
│   └── enetstl_hash_simd_bit/    ← 共用的兩個標頭（純量 XXH32、向量 XXH32）
├── integration/
│   └── enetstl-module-integration.patch  只含 src/LKMs/eNetSTL 的改動（hash_simd_bit + hash_simd_comp）；
│                                         它會 include src/LKMs/enetstl_hash_simd_{bit,comp}/，需要先把這兩個模組目錄放進上游
├── cuckoo/                       ← d-ary Cuckoo NF 與實驗腳本
│   ├── bpf/cuckoo_nf.bpf.c           NF（ebpf / kern / enetstl / noguard / noop 五個版本）
│   ├── runner/cuckoo_testrun.c       正確性驗證 + BPF_PROG_TEST_RUN 量測
│   ├── tools/cand_position.c         候選位置分布
│   ├── cuckoo_nf_shared.h
│   ├── Makefile                      make / make load / make unload
│   ├── run_all.sh                    完整實驗
│   ├── gather_ablation.sh            gather 消融
│   └── analyze_cuckoo.py             統計、表格、畫圖
├── nf/bloom_nf_shared.h          ← 封包 key 結構與 key 產生方式（與 Bloom 實驗共用）
├── scripts/env_info.sh           ← 記錄機器環境
├── results/                      ← 所有原始資料與統計結果（見附錄）
└── figs/                         ← 本報告的 5 張圖
```

---

## TL;DR

1. **API 實作完成並驗證**：`bpf_hash_simd_comp(key, key__sz, table, table__sz, HSC_ARG(d, op, kick, slot_sz))`。
   - 用**一個 AVX2 批次**（8 個 lane）同時算出 d 個候選位置（d ≤ 7）和 key 的 32-bit signature。
   - 用 `vpgatherdd` 一次讀出 d 個候選 slot 的 signature，**一次比較**得到「相符」和「空位」兩個 bitmask。
   - 只有 signature 相符的 slot 才做完整 key 比對（`memcmp`），而且是在 `kernel_fpu_end()` 之後才做。
   - LOOKUP 回傳 slot index。INSERT 會占用第一個空的候選 slot，或指定一個要踢出的 victim，讓 BPF 程式自己完成 cuckoo walk。
   - 可以獨立載入（`api/enetstl_hash_simd_comp/`），也已整合進上游 `eNetSTL/module.c`（`integration/enetstl-module-integration.patch`）。
2. **正確性**：
   - **單元測試**：user-space 共 **10,163,008 項檢查，0 失敗**。內容包括：
     - 純量版、AVX2 版和一個獨立寫成的天真參考模型，在 d=1..7、8 種 key 長度、5 種表格大小下，回傳值逐一相同，最終表格逐 byte 相同；
     - 一個 signature 雜湊值剛好為 0 的 key（暴力搜尋找到）；
     - 偽造的 signature 碰撞，必須判定為 miss；
     - 13 種不合法參數。
   - **變異測試**：故意注入 6 個 bug，**全部被抓到**。
   - **NF 實測**：21 組設定 × 4 個版本，共 84 次插入，**表格全部逐 byte 等於 user-space 參考表**；踢出次數、遺失數量也和參考完全一致。成員查詢全部命中、值正確；非成員查詢共 1,048,576 × 84 次，**命中 0 次**。
3. **雜湊家族品質（已量測）**：相同的「隨機漫步 + 最多 500 次踢出」演算法下，用 XXH32 + 本 API 的 seed 達到的負載率，與用**理想隨機雜湊**的對照組相差不到 0.02（例：d=4 時 0.9564 vs 0.9568）。也就是說，這組 seed 沒有 Bloom 報告中 64 MiB 的問題。
4. **效能**（本機、BPF_PROG_TEST_RUN、單核心、64B 封包、30 輪交錯量測、中位數）：
   - **有 FPU 保護的 eNetSTL 在 42 格中 36 格顯著比 eBPF 慢**（最低 **0.40×**）。
   - **只有在「查詢不存在的 key、d 大」時顯著較快**，共 6 格：
     - 40% 負載：d=7 時 1.13×（96 KiB）、1.29×（1.5 MiB）、**1.46×**（24 MiB，95% CI [1.44, 1.49]）；d=4、24 MiB 時 1.03×；
     - 80% 負載：d=7 時 1.05×（1.5 MiB）和 1.37×（24 MiB）。
   - **查詢存在的 key 時 eNetSTL 一律較慢（0.40–0.73×）**。原因已量測：插入時優先放進第一個空的候選位置，所以 40% 負載下約 80% 的 key 在第 0 個候選位置。純量的 lazy 查詢平均只算 **2.23–2.28 次**雜湊（80% 負載時 2.71–2.92 次），SIMD 每次都要算完整一批。
   - **FPU 保護（`kernel_fpu_begin/end`）每封包 51–80.5 ns**（42 格中位數 74.5 ns），和 Bloom 實驗的 69.5 ns 一致。拿掉保護（`noguard`，**不安全**，只用於量測）後，miss 工作負載在 d ≥ 3 時大多比 eBPF 快，最高 **2.15×**（d=7、1.5 MiB、40% 負載）；hit 工作負載仍然全部比 eBPF 慢。
   - **user space 沒有 FPU 和 kfunc 成本**時，AVX2 在 miss、d ≥ 2 時打平或較快（d=7 時 **2.45×**），在 hit 時一律較慢（0.45–0.63×）。**gather 不是瓶頸**：改用純量 load 的消融版本沒有比較快。
5. **和論文的關係**：論文 Table 2 把 `hash_simd_comp` 和 `hash_simd_cnt`、`hash_simd_bit` 放在同一列，標示「↑ 5.7×」，但沒有單獨評估 d-ary Cuckoo，所以**無法直接對照**。本實驗的結論是：這個 API 只在「每次查詢都必須檢查全部 d 個候選位置」的情境（miss、d 大）才有優勢。

### 實測 vs 估算 聲明

| 項目 | 狀態 | 說明 / 原始檔 |
|---|---|---|
| 正確性（表格相等、踢出 / 遺失次數、命中數） | **實測** | `results/correctness.csv`、`run.log` |
| 單元測試、變異測試 | **實測** | `results/unit_test.txt`；變異測試的步驟見第 3.5 節 |
| 負載率（XXH32 vs 理想隨機） | **實測**（每格 5 次試驗） | `results/load_factor.csv` |
| ns/packet、加速比、淨成本、FPU 保護成本 | **實測**（30 輪，中位數 + bootstrap 95% CI） | `results/bench.csv` → `summary_*.csv` |
| 候選位置分布、hit 的平均雜湊次數 | **實測**（由參考表計算） | `results/candidate_position.csv` |
| miss 的平均雜湊次數 | **估算**：d + 1 − (1 − 占用率)^d（假設占用隨機分布） | 同上，`miss_hashes_scalar_est` 欄 |
| user-space 微基準、gather 消融 | **實測**（3 次的中位數，**沒有 CI**） | `results/gather_ablation.csv` |
| d 的負載門檻 c_d | **文獻值**（不是本實驗量測） | 第 2 節 |
| kfunc 呼叫與回傳成本約 20–35 ns | **估算**：noguard 淨成本（57–62 ns）減去 user-space AVX2 時間（27–38 ns） | 第 6 節 |
| 80% 負載下純量 miss 反而變快的原因 | **推測，未驗證**（VM 沒有 PMU） | 第 6 節 |

---

## 1. 環境與實驗設計

| 項目 | 設定 |
|---|---|
| 量測 | `BPF_PROG_TEST_RUN`，64 B Ethernet/IPv4/UDP 封包，repeat = 1,000,000，指標為核心回報的 `duration`（ns/packet） |
| 交錯 | 每輪把「5 個版本 × 2 種工作負載」打亂順序後依序執行（Fisher–Yates），共 30 輪，固定在 CPU 1 |
| 統計 | 中位數；95% CI 用 bootstrap（10,000 次重抽樣）；加速比和淨成本用**配對** bootstrap（同一輪的資料一起重抽） |
| 表格大小 | 2^12 / 2^16 / 2^20 個 slot，每個 24 B，即 96 KiB（放得進 L2）、1.5 MiB（放得進 L3）、24 MiB（超過 16 MiB L3） |
| d | 40% 負載：2, 3, 4, 7；80% 負載：3, 4, 7（d=2 的負載上限是 0.5，無法到 80%） |
| key | 5-tuple 共 13 bytes。成員 key 是 `src_ip ^= i`；非成員 key 是 `src_ip ^= c, dst_ip ^= 0xA5A5A5A5`（和 Bloom 實驗相同） |
| 工作負載 | `hit`：查詢成員，依序輪替；`miss`：查詢從未插入過的 key |
| 預填 | 由 NF 自己插入 n = load × N 個成員（在 BPF 內用 `bpf_loop` 做 cuckoo walk，最多踢 128 次）。量測時表格等於參考表，量測後再檢查一次是否沒變 |

**版本**（同一份 `cuckoo/bpf/cuckoo_nf.bpf.c`，用 `-DVARIANT` 編出不同版本）：

| 版本 | 探測方式 |
|---|---|
| `ebpf` | 純 eBPF：一個一個算 XXH32，逐 slot 比對，邏輯和 Kernel 純量版完全相同（lazy signature） |
| `kern` | kfunc `bpf_hash_simd_comp_scalar`：同一套純量邏輯，編譯成原生 kernel C |
| `enetstl` | kfunc `bpf_hash_simd_comp`：AVX2 + gather + 平行比較，有 FPU 保護 |
| `noguard` | 同上但沒有 `kernel_fpu_begin/end`（**不安全**，只用來量測 FPU 保護的成本） |
| `noop` | 和其他版本做一樣的事，只是不做探測（固定成本） |

**表格放在哪種 map**：用 `BPF_MAP_TYPE_ARRAY`（一個大元素，`BPF_F_MMAPABLE`），不用 PERCPU_ARRAY。理由和 Bloom 相同：key-value 表是所有 CPU 共享的狀態，PERCPU 會讓每顆 CPU 只看得到自己插入的 key。代價是插入要自己序列化（見第 7 節）。

---

## 2. 原理

### 2.1 d-ary Cuckoo hash（Fotakis et al. 2005，論文參考文獻 [27]）

每個 key 有 d 個候選位置 h_0(x) … h_{d−1}(x)，存在其中任意一個。查詢只需要看這 d 格，所以最壞情況是 O(d)。插入時如果 d 格都滿了，就踢出其中一個舊 key，把它移到它自己的其他候選位置，一路踢下去（random walk）。

當表格夠大時，d 越大，能放滿的負載率門檻 c_d 越高。以下是**文獻值**：

| d | 2 | 3 | 4 | 5 | 6 | 7 |
|---|---|---|---|---|---|---|
| c_d（最佳配置的門檻） | 0.5 | 0.918 | 0.977 | 0.992 | 0.997 | 0.999 |

實際的隨機漫步受到踢出次數上限的限制，會比 c_d 早失敗。本實驗在 2^16 格、最多 500 次踢出的條件下量到（第 5.4 節）：

| d | 2 | 3 | 4 | 5 | 6 | 7 |
|---|---|---|---|---|---|---|
| 第一次插入失敗時的負載（5 次試驗平均） | 0.45 | 0.88 | 0.96 | 0.98 | 0.99 | 0.99 |

### 2.2 signature 與平行比較

完整 key 可能很長，不適合放進 SIMD 暫存器一起比較。所以每個 slot 存一個 32-bit **signature**，它是 key 的第 8 個雜湊值，**只和 key 有關、和放在哪一格無關**。

查詢時先比較 d 個 signature（一個 SIMD 比較指令），相符的才做完整比對。對一個不相符的非空 slot，signature 撞到的機率是 2^−32，所以完整比對幾乎只發生在真正命中的時候。signature 0 保留給「空格」，雜湊值剛好是 0 的 key 會改存成 1。

### 2.3 每次查詢要算幾次雜湊（純量 lazy vs SIMD）

純量版本（eBPF、Kernel）依序計算 h_0, h_1, …：

- **命中**：在第 p 個候選位置找到時，共算 (p+1) 個候選雜湊，再加 1 個 signature 雜湊。
- **未命中**：要算滿 d 個候選雜湊。只要 d 格中有任何一格不是空的，就還要再算 signature，所以期望值約為 d + 1 − (1−α)^d。

SIMD 版本固定算一個 8-lane 批次，雜湊成本和 d 無關。

插入策略是「依雜湊順序放進第一個空格」，所以 key 會集中在前面的候選位置。用實際的參考表量到：

| 負載 | 位置 0 | 位置 1 | 位置 2 | … | hit 平均雜湊數（實測） | miss 平均雜湊數（估算） |
|---|---|---|---|---|---|---|
| 0.40（d=4，2^16） | 79.8% | 14.9% | 4.0% | 1.3% | 2.27 | 4.87 |
| 0.80（d=4，2^16） | 54.1% | 22.5% | 13.4% | 10.0% | 2.79 | 5.00 |
| 0.40（d=7，2^16） | 80.1% | 14.4% | 3.7% | … | 2.28 | 7.97 |

（完整資料：`results/candidate_position.csv`）

**推論**：hit 時純量只要算約 2.3 個雜湊，SIMD 沒有空間發揮。miss 時純量要算 d+1 個，d 越大，SIMD 越有利。第 5 節的量測結果符合這個推論。

---

## 3. API 原始碼解說：`hash_simd_comp`

原始碼在 `api/enetstl_hash_simd_comp/`（本資料夾內的副本；上游位置是 `src/LKMs/enetstl_hash_simd_comp/`）：

| 檔案 | 內容 |
|---|---|
| `hash_simd_comp_defs.h` | 表格布局、`HSC_ARG` 打包、回傳值、`hsc_seeds[8]`。只用 `__u32`，BPF、kernel、user space 共用 |
| `hash_simd_comp_core.h` | `hsc_run()`：參數檢查、純量路徑、SIMD 路徑（含 FPU 保護和自動退回純量）、完整比對、占用空格 |
| `hsc_avx2.c` | **這個 API 唯一用 `-mavx2` 編譯的檔案**：雜湊、gather、比較，結果只以純量形式傳出 |
| `module.c` | kfunc 註冊。`_scalar` 和 `_noguard` 兩個量測用 kfunc 由 `.filter` 隱藏，只有 `expose_bench=1` 時開放 |
| `enetstl_hash_simd_comp.h` | 給 BPF 程式的宣告，並附插入協定的範例 |
| `test/test_hash_simd_comp.c` | 單元測試 T1–T6，以及 `--bench` 微基準 |

向量版 XXH32 抽出成 `api/enetstl_hash_simd_bit/hsb_xxh32_avx2.h`，兩個 API 共用。`hash_simd_bit` 的單元測試在重構後重跑，仍是 164,976,088 項檢查、0 失敗。

### 3.1 介面

```c
int bpf_hash_simd_comp(const void *key, u32 key__sz,
                       void *table, u32 table__sz,
                       u32 arg);   /* HSC_ARG(d, op, kick, slot_sz) */
```

- `table` 是 N = 2^n 個 slot 的陣列，每個 slot `slot_sz` bytes：`[u32 sig | key 位元組 | 呼叫端的 value…]`。
- `arg` 的打包方式（因為 kfunc 最多只能有 5 個參數，同 Bloom 報告）：
  - bits 0–3：d（1..7）
  - bits 4–7：op（LOOKUP / INSERT）
  - bits 8–15：kick
  - bits 16–31：slot_sz（4 的倍數，至少 4 + key__sz）
- 回傳值：

| 回傳 | 意義 |
|---|---|
| `idx`（≥ 0） | 找到 key，在第 idx 格 |
| `idx \| HSC_RET_NEW` | INSERT：原本沒有這個 key，API **已經寫入 sig 和 key**，呼叫端再寫 value |
| `idx \| HSC_RET_VICTIM` | INSERT：d 格全滿，什麼都沒寫；idx 是候選位置 `kick % d`，由呼叫端踢出 |
| `-ENOENT` | LOOKUP 沒找到 |
| `-EINVAL` | 參數不合法，表格完全沒被動到 |

**插入協定**（cuckoo walk 由 BPF 程式自己做，API 只做單步）：

1. 收到 VICTIM 時，把該 slot 的 key 和 value 複製到 stack，並把 sig 設為 0。
2. 用同一個 key 再呼叫一次 INSERT。這時只有剛清出的那格是空的，所以一定回傳 `idx | NEW`；NF 會檢查這一點，不符就算錯誤。
3. 寫入 value，改用被踢出的 key 繼續。

這樣 BPF 端**永遠不需要自己算 signature**，所以「純 eBPF 和 kfunc 混用」時，雜湊家族也不會出現不一致。

### 3.2 SIMD 路徑（`hsc_avx2.c`）

```c
h      = hsb_xxh32_x8_vec(key, len, hsc_seeds[0..7]);   // 8 lane XXH32
idx    = h & (N-1);                 off = idx * slot_sz;  // 候選位置
sig    = broadcast(h[7]); sig += (sig == 0);              // 0 保留給空格
active = lane < d;
slots  = mask_i32gather_epi32(0, table, off, active, 1);  // d 個 sig
match  = movemask((slots == sig) & active);
empty  = movemask((slots == 0)   & active);
```

在 `kernel_fpu_end()` 之後，純量程式碼依雜湊順序對 `match` 中的每一位做 `memcmp`，第一個相符的就回傳。如果是 INSERT，則取 `empty` 的最低位元占用。

**FPU 保護**：和 `hash_simd_bit` 相同。只有 `may_use_simd()` 成立時才進入 `kernel_fpu_begin/end`，否則（例如 hard IRQ）改走純量路徑，結果相同。只有 `hsc_avx2.o` 用 `-mavx2` 編譯；`objdump` 確認 `module.o` 沒有任何 xmm/ymm 指令。

### 3.3 Verifier 與邊界

- **verifier 證明的部分**：`key__sz` 和 `table__sz` 透過 `__sz` 慣例，讓 verifier 在載入時證明 `[key, key+key__sz)` 可讀、`[table, table+table__sz)` 可寫（map value）。
- **API 執行時保證的部分**：所有存取都是 `idx * slot_sz + [0, slot_sz)`，且 idx < table__sz / slot_sz，所以一定落在已證明的範圍內。
- **API 執行時檢查的部分**（不合法時回傳 `-EINVAL`）：
  - d ∈ 1..7，op ∈ {0, 1}；
  - key 長度 ≥ 1；
  - slot_sz 是 4 的倍數，且 ≥ 4 + key 長度；
  - table__sz 能被 slot_sz 整除、slot 數是 2 的冪次、table__sz ≤ 2^30。2^30 的上限保證 gather 的帶號 32-bit offset 不會溢位。
- **BPF 端的責任**：BPF 程式用回傳的 idx 存取 value 時，仍要自己 `& (N-1)`，讓 verifier 知道範圍。

### 3.4 為什麼 d ≤ 7

8 個 lane 剛好是一個 AVX2 批次：lane 0..d−1 放候選位置，lane 7 放 signature。若要 d = 8，就需要第二個批次，或 signature 要從某個候選雜湊的高位元推導，但這樣 signature 會和放的位置有關，違反第 2.2 節的要求。實務上的 d-ary cuckoo 多用 d = 2–4，d ≥ 5 時負載門檻已在 0.99 以上，所以這個限制影響不大。

### 3.5 測試

| 測試 | 內容 | 結果 |
|---|---|---|
| T1 | 8 個 seed 互不相同；AVX2 每個 lane 的 idx 和 sig 等於純量 XXH32（key 長度 1..80，各 200 個隨機 key，4 種表格大小） | 通過 |
| T2/T3 | d=1..7 × key 長度 {1,3,4,13,16,17,37,64} × slot 數 {1,2,16,1024,16384} × 2 種 slot 大小，隨機插入（含 cuckoo walk）；**參考模型、純量版、AVX2 版**每次 API 回傳值相同、最終表格相同；成員找得到且值正確、找到數 + 遺失數 = 插入數；非成員不會配到別的 key | 通過 |
| T4 | 在 d 個候選位置放 signature 相同、key 不同的 slot，三個實作都要回傳 `-ENOENT` | 通過 |
| T4b | key `0x93adb525`（4 bytes）的 signature 雜湊值剛好為 0（暴力搜尋 2^32 找到），必須存成 1，而且找得到 | 通過 |
| T5 | 13 種不合法參數，以及超過 2^30 的表格，都回傳 `-EINVAL`，表格沒被修改 | 通過 |
| T6 | 負載率：XXH32（隨機 key 和結構化 key）不比理想隨機雜湊差超過 0.02 | 通過 |

**變異測試**：注入 6 種 bug，全部被抓到。

| 注入的 bug | 失敗項數 |
|---|---|
| active mask 多一個 lane | 386,834 |
| 拿掉 sig 0→1 的修正 | 3（只有 T4b 抓得到，所以才補了這個測試） |
| empty mask 沒有限定在 active lane | 611,369 |
| signature 取錯 lane | 64,563 |
| 純量版選錯第一個空格 | 2,978,030 |
| victim 的取模錯誤 | 509,396 |

---

## 4. d-ary Cuckoo NF

`cuckoo/bpf/cuckoo_nf.bpf.c`：

1. 解析 Ethernet/IPv4/UDP-TCP，取出 5-tuple。
2. **插入模式**：取下一個成員 key，`bpf_loop` 最多做 128 步 `walk_step`，每一步可能呼叫 `COMP()` 兩次（踢出時）。
3. **查詢模式**：呼叫一次 `COMP(LOOKUP)`。查成員時還會驗證 value 是否等於成員編號。

`COMP` 依版本不同，對應到純 eBPF 函式或其中一個 kfunc。

`ebpf_comp()` 是 API 契約的純 eBPF 實作，候選順序、lazy signature、第一個空格、`kick % d` 都和 kernel 純量版相同。它用和 Bloom 相同的 `bloom_xxh32()`（4-byte 對齊讀取），完整比對 5 個欄位，寫入時只寫 13 個 key bytes。所以 pad bytes 從頭到尾都是 0，四個版本的表格才可能逐 byte 相同（實測確實相同）。

踢出時用哪個 kick 由 `.bss` 的計數器決定：`ck_kick(c) = (c × 2654435761) >> 24`。這讓 user-space 參考表能一步一步重現 BPF 內的 walk。

---

## 5. 結果

完整表格（中位數、95% CI、加速比、淨成本）見 `results/tables.md`。

### 5.1 正確性

21 組設定 × 4 個版本全部 OK（`results/correctness.csv`）。

- **遺失（walk 失敗）只出現在接近 d 負載上限的設定**：
  - d=2：2^16 時 2 個、2^20 時 37 個（40% 負載）；
  - d=3：2^16 時 2 個、2^20 時 4 個（80% 負載）。
- **各版本的數字都和參考表完全相同**：遺失數、踢出次數（例：d=3、2^20、80% 負載時是 580,759 次）、首次就找到空格的次數。
- **查詢**：成員命中數 = n − 遺失數，value 錯誤 0 次。量測期間 6,300 筆紀錄中，`errors` 和 `bad_val` 都是 0，miss 工作負載的命中數也都是 0（`analyze_cuckoo.py` 會 assert 這些條件）。

### 5.2 查詢時間

![lookup 0.40](figs/cuckoo_fig_lookup_load400.png)

![lookup 0.80](figs/cuckoo_fig_lookup_load800.png)

![speedup](figs/cuckoo_fig_speedup.png)

摘要（`results/summary_speedup.csv`，相對 eBPF，以配對 bootstrap 95% CI 判斷顯著性）：

| 比較 | 顯著較快 | 不顯著 | 顯著較慢 | 範圍 |
|---|---|---|---|---|
| eNetSTL vs eBPF | 6 | 0 | 36 | 0.40×–1.46× |
| eNetSTL vs Kernel 純量 | 7 | 3 | 32 | |
| Kernel 純量 vs eBPF | 0 | 0 | 42 | 0.70×–0.94× |
| noguard vs eBPF | 16 | 2 | 24 | 0.61×–2.15× |

eNetSTL 顯著快於 eBPF 的 6 格**全部是 miss 工作負載**：

| 負載 | d | 表格 | eBPF ns | eNetSTL ns | 加速比 [95% CI] |
|---|---|---|---|---|---|
| 0.40 | 4 | 24 MiB | 292.0 | 283.0 | 1.03× [1.01, 1.06] |
| 0.40 | 7 | 96 KiB | 213.0 | 188.5 | 1.13× [1.11, 1.16] |
| 0.40 | 7 | 1.5 MiB | 249.0 | 193.0 | 1.29× [1.26, 1.33] |
| 0.40 | 7 | 24 MiB | 448.5 | 307.0 | 1.46× [1.44, 1.49] |
| 0.80 | 7 | 1.5 MiB | 201.0 | 191.0 | 1.05× [1.04, 1.08] |
| 0.80 | 7 | 24 MiB | 414.0 | 302.5 | 1.37× [1.35, 1.40] |

### 5.3 淨成本與 FPU 保護

![netcost](figs/cuckoo_fig_netcost.png)

淨成本 = 版本時間 − noop 時間；noop 本身是 53–57.5 ns。

- **eNetSTL 的淨成本**：96 KiB 和 1.5 MiB 時，幾乎不隨 d 和工作負載變化，hit 為 148.5–159.0 ns、miss 為 133.5–143.0 ns。表格放不進 cache 時（24 MiB）會增加：hit 為 224.5–278.5 ns，miss 為 212.0–253.0 ns。
- **FPU 保護（enetstl − noguard）**：42 格的範圍是 51.0–80.5 ns，中位數 74.5 ns。表格放得進 cache 時約 70–80 ns，24 MiB 時約 51–64 ns。
- **eBPF 的淨成本**：hit 時 26.5–39.5 ns（40% 負載，96 KiB / 1.5 MiB）；80% 負載下增加到 35.5–64.0 ns，因為 key 較常不在第 0 個候選位置。miss 時隨 d 線性增加，1.5 MiB 下從 61.5 ns（d=2）增加到 194.5 ns（d=7）。

### 5.4 雜湊家族的負載率

| d | 理想隨機雜湊 | XXH32 + 隨機 key | XXH32 + 結構化 key |
|---|---|---|---|
| 2 | 0.4348 | 0.4517 | 0.4456 |
| 3 | 0.8801 | 0.8796 | 0.8836 |
| 4 | 0.9568 | 0.9564 | 0.9571 |
| 5 | 0.9787 | 0.9794 | 0.9795 |
| 6 | 0.9894 | 0.9893 | 0.9891 |
| 7 | 0.9928 | 0.9932 | 0.9933 |

（2^16 格、最多 500 次踢出、每格 5 次試驗平均，`results/load_factor.csv`）

### 5.5 user space（沒有 FPU 保護和 kfunc 成本）與 gather 消融

![microbench](figs/cuckoo_fig_microbench.png)

| 工作負載 | d | 純量 ns | AVX2 + gather ns | AVX2 + 純量 load（消融） | 純量 / AVX2 |
|---|---|---|---|---|---|
| hit | 1–7 | 19.7–21.6 | 32.5–45.1 | 36.3–54.4 | 0.45–0.63 |
| miss | 2 | 27.9 | 26.9 | 30.8 | 1.04 |
| miss | 4 | 51.2 | 32.1 | 36.8 | 1.60 |
| miss | 7 | 89.4 | 36.4 | 44.9 | 2.45 |

（2^16 格、45% 負載，3 次的中位數，`results/gather_ablation.csv`；`microbench.csv` 是較早單跑一次的原始資料，其中 d=7 miss 為 63.7 ns，是離群值，不採用）

---

## 6. 分析

### 已驗證

1. **hit 時 SIMD 比較慢，主要是演算法原因，不是實作問題**。
   - 證據一：插入策略讓約 80%（40% 負載）或 50–59%（80% 負載）的 key 放在第 0 個候選位置，純量 lazy 查詢平均只算 2.23–2.92 個雜湊（`candidate_position.csv`）。
   - 證據二：user space 裡沒有 FPU 和 kfunc 成本，SIMD 一個批次（約 32–45 ns）仍然比純量的約 20 ns 貴。
   - 證據三：純量的 hit 時間幾乎不隨 d 變化（19.7–21.6 ns）。
2. **miss 時 SIMD 的優勢隨 d 增加**。純量時間隨 d 線性增加（user space 每多一個候選約 +12 ns；eBPF 在 1.5 MiB 時每多一個候選約 +27 ns），SIMD 時間幾乎固定。
3. **FPU 保護是 eNetSTL 輸給 eBPF 的最大單一因素**（每封包 51–80.5 ns）。少了這筆成本的 noguard，在 miss、d ≥ 3 的 18 格中有 16 格顯著比 eBPF 快、1 格不顯著（另 1 格較慢：80% 負載、d=3、96 KiB）。noguard 在 hit 時仍然全部比 eBPF 慢，所以就算拿掉保護，hit 也贏不了。
4. **gather 不是瓶頸**：消融版本把 `vpgatherdd` 換成 d 次純量 load，沒有一格比較快（`gather_ablation.csv`）。
5. **表格超過 L3（24 MiB）時，SIMD 在 miss 上的優勢更大**（d=7 時 1.46× vs 96 KiB 時 1.13×）。純量 eBPF 的 d 次記憶體讀取彼此有依賴（先算雜湊才知道讀哪裡，而且要先判斷前一格），gather 則一次發出 d 個獨立讀取。這和 eBPF miss 時間在 24 MiB 時大幅增加（d=7 時從 249 ns 增加到 448.5 ns）一致。這裡「讀取能否平行」是由程式結構推論，**沒有用 PMU 量測**。
6. **Kernel 純量 kfunc 一律比 eBPF 慢**（0.70–0.94×），和 Bloom 實驗的結論一致。邏輯相同時，kfunc 呼叫本身（在 SRSO「Safe RET」和 retpoline 下）的成本超過原生 C 的好處。

### 估算或推測（未驗證）

- **kfunc 呼叫與回傳約 20–35 ns**：noguard 在 96 KiB 和 1.5 MiB 的 miss 淨成本是 57–62 ns，user-space AVX2 是 27–38 ns，差距約 20–35 ns。這是兩種量測方式相減，只能當估算。
- **80% 負載時純量 miss 反而比 40% 快**（例：eBPF、d=3、96 KiB，129.0 → 107.0 ns；Kernel 155.0 → 129.0 ns），儘管估算的雜湊數略多（3.78 → 3.99）。推測原因是分支預測：40% 占用時，「這格是否為空」的分支接近隨機；80% 時大多是「非空」，比較好預測。這台 VM 沒有 PMU，無法量測分支預測失誤次數，所以**只是推測**。
- **換一台沒有 SRSO 的 Intel 機器**：FPU 保護和 kfunc 成本可能較低，交叉點會往小 d 移動。**沒有量測**。

### 與論文比較

- 論文 Table 2 的「↑ 5.7×」是 `hash_simd_cnt / bit / comp` 三個 API 共用的數字，論文沒有說明 `hash_simd_comp` 本身的量測設定，也沒有 d-ary Cuckoo 的 NF 評估，所以**無法逐項對照**。
- 論文中最接近的評估是 Cuckoo Switch（blocked cuckoo，使用 `hw_hash_crc` + `find_simd`）。它平均快 27.4%，滿載時 33.08%；論文的解釋是負載越高，bucket 內要比較的次數越多。這和本實驗的觀察方向相同：**要檢查的候選越多，SIMD 越有利**。但兩者的資料結構和 API 都不同，數字不能直接比較。

---

## 7. 限制

1. **單一平台**：AMD Zen 4 VM，2 vCPU，SRSO 防護開啟，沒有 PMU。結論不能直接推廣到其他 CPU。
2. **只量查詢**：插入（cuckoo walk）的效能沒有量測，只驗證正確性。walk 的成本主要由踢出次數決定，而踢出次數在各版本之間完全相同。
3. **插入沒有並行安全保證**：API 寫入時先寫 key、再用 `smp_wmb()` 寫 sig，避免讀者看到寫到一半的 slot。但兩顆 CPU 同時插入同一張表仍可能競爭，walk 中途也可能讓其他 CPU 暫時查不到正在移動的 key。實務上應該只在一顆 CPU（或控制平面）插入，或加鎖。本實驗都在單核心上執行。
4. **只有 hit 和 miss 兩種純工作負載**：沒有測混合比例，也沒有測 key 分布偏斜（例如熱門 flow 集中在某些候選位置）。
5. **`test_run` 不是真實網卡**：沒有 DMA、cache 污染或中斷。另外 XDP 在真實流量下更常處於 softirq 情境，`may_use_simd()` 的結果可能不同；不過不論結果如何，API 都是正確的，只是可能走純量路徑。
6. **d ≤ 7、key 必須至少 1 byte、slot 數必須是 2 的冪次**。
7. **user-space 微基準只有 3 次重複，沒有 CI**，只作為定性證據。

---

## 8. 在自己的機器上重跑

以下指令都在本資料夾（`hash_simd_comp/`）執行。

```bash
# 0) 前置條件：AVX2 CPU、/lib/modules/$(uname -r)/build（含 vmlinux，給 BTF 用）、dwarves(pahole)、
#    clang、bpftool、libbpf-dev、python3 + numpy/scipy/matplotlib、可用 sudo
# 1) API 單元測試（user space，不需 sudo）
make -C api/enetstl_hash_simd_comp test
# 2) 完整實驗：建置模組 + 60 個 BPF 物件 + runner、載入模組、單元測試、正確性、30 輪量測（約 20 分鐘）
cuckoo/run_all.sh                       # 輸出到 results/
# 3) gather 消融（user space，約 1 分鐘）
cuckoo/gather_ablation.sh
# 4) 候選位置分布（cand_position 已由 make 建好）
(echo "d,lg,load_pm,n,found,frac_pos0,frac_pos1,frac_pos2,frac_pos3,frac_pos4,frac_pos5,frac_pos6,hit_hashes_scalar,miss_hashes_scalar_est"; \
  for lg in 12 16 20; do for d in 2 3 4 7; do cuckoo/build/cand_position $d $lg 400; done; \
  for d in 3 4 7; do cuckoo/build/cand_position $d $lg 800; done; done) > results/candidate_position.csv
# 5) 統計、表格、圖（寫入 results/summary_*.csv、results/tables.md、figs/）
python3 cuckoo/analyze_cuckoo.py
# 6) 卸載模組
make -C cuckoo unload
```

可調參數（環境變數）：`DS_LO`、`DS_HI`、`LGS`、`ROUNDS`、`REPEAT`、`CPU`、`SEED`（見 `cuckoo/run_all.sh`）。

**打包後的驗證**（2026-12-06，在本資料夾內實際執行）：單元測試 10,163,008 項 0 失敗；`make -C cuckoo all` 建出模組與 60 個 BPF 物件；載入模組後跑 d=7、2^16、40% 負載一組，四個版本正確性全部 OK；用 `results/` 的原始資料重跑 `analyze_cuckoo.py`，5 個 `summary_*.csv` 與 `tables.md` 與原結果逐 byte 相同；`cuckoo/gather_ablation.sh` 可正常執行（含消融版的單元測試 PASS）。完整的 `run_all.sh`（約 20 分鐘）沒有在打包後重跑，它呼叫的各步驟已分別驗證。

---

## 9. 延伸問題

1. **讓插入不要總是放第一個空格**：例如改放「最少被占用的候選」或隨機選一個空格。這會讓 key 平均分散到各候選位置，純量 hit 要算的雜湊數變多，SIMD 的 hit 劣勢可能消失。但插入失敗率和 walk 長度會怎麼變？
2. **批次 API**：一次處理 8 個封包的 key，每個 lane 一個 key，只用同一個 seed。這樣一次 `kernel_fpu_begin/end` 的成本能分攤到 8 個封包，FPU 保護的成本預期可降到約 1/8，hit 是否就能贏過 eBPF？
3. **混合式 API**：先用純量算 h_0 並檢查第 0 個候選；沒命中再進 SIMD 路徑。能不能同時拿到 hit 的低延遲和 miss 的平行度？交叉點會在哪裡？
4. **用 CRC32C（`hw_hash_crc`）取代 XXH32**：論文的 Cuckoo Switch 就是這樣做。純量雜湊會便宜很多，SIMD 還有沒有優勢？
5. **在關閉 SRSO 的環境（`mitigations=off` 或 Intel 平台）重跑**：kfunc 呼叫和 FPU 保護的成本各降多少？「每封包約 20–35 ns 的 kfunc 呼叫成本」這個估算是否成立？
6. **真實網卡和多佇列**：表格被多顆 CPU 同時查詢（唯讀）時，24 MiB 表格的 miss 優勢還在嗎？插入改由控制平面執行時，需要什麼同步機制？
7. **分支預測假說**：在有 PMU 的實體機上量 `branch-misses`，驗證「80% 負載時純量 miss 較快」是否真的來自分支預測。

---

## 附錄：檔案與追溯

| 數字 / 圖 | 原始檔 | 產生方式 |
|---|---|---|
| 正確性 | `results/correctness.csv`、`run.log` | `cuckoo_testrun`（`run_all.sh`） |
| 時間、加速比、淨成本、FPU 保護成本 | `results/bench.csv` → `summary_bench.csv`、`summary_speedup.csv`、`summary_netcost.csv` | `analyze_cuckoo.py` |
| 單元測試 | `results/unit_test.txt` | `test_hash_simd_comp --load-csv` |
| 負載率 | `results/load_factor.csv` → `summary_load_factor.csv` | 同上（T6） |
| user-space 微基準、gather 消融 | `results/gather_ablation.csv` → `summary_microbench.csv` | `gather_ablation.sh` |
| 候選位置分布 | `results/candidate_position.csv` | `cuckoo/tools/cand_position.c` |
| 環境 | `results/env.txt`、`dmesg.txt`、`build.log` | `run_all.sh` |
| 所有表格 | `results/tables.md` | `analyze_cuckoo.py` |
| 圖 | `figs/cuckoo_fig_*.png` | `analyze_cuckoo.py` |

`results/microbench.csv` 是較早單跑一次的 user-space 微基準原始輸出，報告不採用（見 5.5 節）；`results/build.log` 中的路徑是原始實驗時的位置（`bloom_bench/cuckoo`），程式碼與本資料夾相同。
