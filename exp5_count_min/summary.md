# eNetSTL（EuroSys '25）QEMU/KVM 復現總結與延伸實作提案

## 1. 復現目標

透過 QEMU/KVM 虛擬機復現一個 NF（Count-min Sketch）的 `eBPF`、`Kernel (LKM)`、`eNetSTL` 三種模式效能對照。

---

## 2. 實驗環境

| 層級 | 採用方案 | 選擇原因 |
| :--- | :--- | :--- |
| **虛擬機平台** | **QEMU/KVM**（`--enable-kvm -cpu host`）+ Ubuntu 22.04 Cloud Image | Host 為 Ubuntu 24.04（Kernel 7.0），無法直接載入論文自訂核心；
| **Guest 核心** | **編譯 Linux 6.6**（套用作者 3 個 patch + 開啟 `CONFIG_RUST=y`、`CONFIG_BPF_CUSTOM_MAP=y`、`CONFIG_DEBUG_INFO_BTF=y`、`CONFIG_9P_FS=y`） | 論文的 Kernel 模式依賴自訂 `BPF_MAP_TYPE_STATIC_CUSTOM_MAP`；自編核心提供完整 build tree，後續要寫**新 NF 的 `.ko` 與新增 kfunc** 才不會遇到缺 header / BTF 衝突 |
| **編譯環境** | **作者 Docker 作為編譯器容器** | 專案要求 `clang-14/15`、`rustc 1.71.1`、`bindgen 0.65.1` 與客製 `bpftool`，用容器編譯可避免弄髒 Host 環境，編譯透過 **9p 共享資料夾**直接掛進 VM 執行 |
| **實驗與紀錄** | 自製 `bench_xdp` + `run_exp5_bench.sh` + `plot_exp5.py` | 自動依序載入/卸載 LKM、輸出 CSV 與論文風格對照長條圖 |

---

## 3. 相較原論文做的改動與原因

**原則：被測量的 NF 程式碼（eBPF `.o` 與核心模組 `.ko`）100% 維持作者原版，只替換外部打流驅動層。**

1. **為何不直接用作者的 `src/python/exp.py`？**
   - 作者原本的評測架構需要**兩台實體機 + Intel XL710 40G 網卡 + DPDK 22.11 / Cisco TRex v3.03** 以 30 Mpps 灌流；`exp.py` 啟動時強制連線遠端 TRex 伺服器。
   - 在單機筆電若改用虛擬網卡直接 VM-to-VM 互打，虛擬網路 I/O 吞吐上限遠低於 NF 運算極限，會導致三種模式全部卡在同一個瓶頸，看不出差距。
2. **我們的改動：通用 `bench_xdp.c`（使用核心內建 `BPF_PROG_TEST_RUN`）**
   - 直接載入任意 `install/bpf_kern_objs/*.o` 的 `xdp_main`，在 Guest 核心內高速重播 64-byte 合法 Ethernet/IPv4/TCP 封包 **200 萬次 × 5 trials**。
   - **好處**：零網卡瓶頸、數據極穩（標準差 < 0.6 ns），且**完全通用**——切換測 `exp3`/`exp4`/`exp6`/`exp7`/`exp8` 或自己寫的新 NF，**不用改測試程式，只要換傳入的 `.o` 與 `.ko`**。


---

## 4. Count-min Sketch 復現實驗結果

環境：QEMU/KVM（Linux 6.6.0, Ryzen 7 5800H `-cpu host`），單核心 `taskset -c 1`，每組 2M pkts × 5 trials：

| Hash 數量 | 純 eBPF (ns/pkt \| Mpps) | eNetSTL (ns/pkt \| Mpps) | Kernel/LKM (ns/pkt \| Mpps) | eNetSTL vs. eBPF 加速 |
| :---: | :---: | :---: | :---: | :---: |
| **2** | 24.20 ns \| 41.33 Mpps | **16.00 ns \| 62.50 Mpps** | 18.80 ns \| 53.22 Mpps | **+51.2% (1.51×)** |
| **4** | 27.00 ns \| 37.04 Mpps | **21.00 ns \| 47.62 Mpps** | 22.00 ns \| 45.45 Mpps | **+28.6% (1.29×)** |
| **6** | 35.40 ns \| 28.25 Mpps | **20.80 ns \| 48.10 Mpps** | 23.00 ns \| 43.48 Mpps | **+70.3% (1.70×)** |
| **8** | 44.40 ns \| 22.53 Mpps | **23.20 ns \| 43.12 Mpps** | 23.20 ns \| 43.12 Mpps | **+91.4% (1.91×)** |

![exp5 Count-min Sketch Comparison](../exp5_count_min/results/exp5_comparison.png)

**核心結論**：
- 完美重現論文 Figure 3(e) 趨勢：純 eBPF 隨 Hash 數線性變慢（吞吐量腰斬），而 eNetSTL 靠 AVX2 單次平行計算 8 個雜湊在 Hash = 4/6/8 時耗時幾乎持平，Hash = 8 時領先純 eBPF **+91.4%** 且與 Kernel/LKM 實作完全打平（皆 23.20 ns）。
- Hash = 2/4/6 時 eNetSTL 甚至略快於 Kernel/LKM（1~2.8 ns），因為 kfunc JIT 為直接 `call` 指令且預載 `SEEDS_VEC`，比 `static_cmap` 函式指標間接跳轉更省指令。


---

## 5. 延伸實作方向

### Idea A：補齊作者「論文有提、但開源未實作」的 eNetSTL 元件 + 實作 Bloom Filter NF

經核對論文 Table 2 與開源 repo，作者**論文列出但開源程式碼實際缺少**以下 4 個 API：
1. **`hash_simd_bit`**（SIMD 多雜湊後直接設定/查詢 bitmap — Bloom Filter 核心）
2. **`hash_simd_comp`**（SIMD 多雜湊後平行比對 key — d-ary Cuckoo 核心）
3. **`reduce_simd`**（SIMD 平行找最小/最大值 — HeavyKeeper / CSS / HSS 核心）
4. **`popcnt`**（硬體 bit count 指令 — Rank-Indexed / VBF / Tiny Table 核心）

**推薦實作項目：Bloom Filter NF（eBPF / Kernel / eNetSTL 三版）+ 新增 `bpf_hash_simd_bit_set` / `bpf_hash_simd_bit_lookup` kfunc**
- **優點**：
  - Bloom Filter 演算法邏輯非常簡單明瞭，但屬於論文 35 個 NF 中**未被實測與開源**的項目。
  - 新增的 `bpf_hash_simd_bit` 與已實作的 `bpf_hash_smid_cnt_u32`（見 `hash_alg_post.h`）結構高度對稱，可作為對照與參考。
  - 可用完全相同的控制變數（Hash 數 $k = 2, 4, 6, 8$）畫出跟 Count-min Sketch 對應的實驗圖，同時展示「Insert」與「Lookup」兩種操作。

### Idea B：實做論文 35 個以外的 NF


1. **LRU Cache / Flow Cache (連線快取)**
   - **在做什麼**：就像 CPU 的多路組相連快取（例如每組 16 格），紀錄最近出現的連線與最後存取時間。封包進來先看 16 格有沒有命中（Hit），沒命中就淘汰「時間最舊（最小值）」的那一格換成新連線（論文 §4.5 也特別點名 LRU 是 eNetSTL 未來典型應用）。
   - **為什麼適合 eNetSTL**：純 eBPF 要寫迴圈逐格掃 16 格；eNetSTL 可以用 **`find_simd` 一次比對 16 格找命中**，再用 **`reduce_simd`（順便補齊論文未開源的元件）一次找 16 格的最小值做淘汰**。純陣列好寫、加速明顯、概念簡單。
2. **Multi-Flow Token Bucket Rate Limiter (傳輸限流)**
   - **在做什麼**：每條連線/IP 有一個存「代幣」的桶子，隨時間補充代幣、每收一包扣 1 個代幣，不夠就丟包限流。
   - **為什麼適合 eNetSTL**：單一桶子太簡單看不出差距，但在實務上要管理成千上萬條流——每個封包都要先「雜湊查表找出對應的桶子」再更新代幣，可用 **`hw_hash_crc` + `find_simd`** 加速找桶。
