# eNetSTL 擴充 API：`hash_simd_bit`（Phase 1：API 實作與單元件微基準）

本資料夾依小組 **方案 1（`patches/` + `overlay/` + `apply.sh`）** 規範整理，補齊 EuroSys '25 論文 Table 2 列出但開源倉庫未實作的 **`hash_simd_bit`** API（基準上游 commit：`1399664`）。

> **文件索引**：
> - **Phase 1（本文件）**：`bpf_hash_simd_bit_{set,test}` kfunc 實作、單元驗證與單 API 純運算微基準（`results/phase1_micro/`）
> - **Phase 2（獨立文件）**：[BLOOM_FILTER_NF.md](BLOOM_FILTER_NF.md) — 完整 XDP Bloom Filter NF（`NativeBPF` / `eBPF` / `eNetSTL` / `Kernel` 四模式對照，對應 `results/phase2_bloom_filter/`）

---

## 1. 新增 kfunc API 規格

依據原作者於 `src/LKMs/eNetSTL/module.c` 依子操作拆分的命名慣例，提供兩個高階統一後處理 kfunc：

```c
// 1. 平行計算 hash_num 個 xxHash32 (AVX2)，並將 bitmap 中對應 bit 設為 1（含 test-before-set 優化）
void bpf_hash_simd_bit_set(const struct pkt_5tuple *buf, void *mem,
                           u64 size__sz, u32 hash_num);

// 2. 平行計算 hash_num 個 xxHash32 (AVX2)，檢查對應 bit 是否全為 1
//    回傳：1 = 全部命中 (Hit)，0 = 至少一個為 0 (Miss)，-EINVAL = 參數不合法
int  bpf_hash_simd_bit_test(const struct pkt_5tuple *buf, const void *mem,
                            u64 size__sz, u32 hash_num);
```

**安全與設計重點**：
- 參數 `mem` 搭配 `size__sz` 交由 eBPF Verifier 靜態檢查記憶體邊界。
- 核心端防禦檢查：`buf`/`mem` 非空、`size__sz` 必須為 `>= 8` 且為 2 的次方、`1 <= hash_num <= 8`。
- 直接複用 `hash_alg_post.h` 的 `SEEDS_VEC` 與 `xxhash_simd.h` 的 `xxh32_avx2_pkt5()`，與純 eBPF 的 `xxh32()` 結果 100% 位元一致。
- `hash_simd_bit_set` 採用 **test-before-set**（僅在該 bit 尚為 `0` 時才執行 `WRITE_ONCE`），避免重複熱流造成 L1 Cache 寫入與 Store Queue 壅塞。

---

## 2. 檔案結構與對應位置

```text
hash_simd_bit/
├── README_micro.md                                            # Phase 1 文件：API 規格、單元測試與微基準
├── BLOOM_FILTER_NF.md                                   # Phase 2 文件：完整 Bloom Filter NF（4 模式實測）
├── apply.sh                                             # 一鍵套用至 eNetSTL/
├── patches/
│   └── 0001-register-hash-simd-bit.patch                # 修改 eNetSTL/src/LKMs/eNetSTL/module.c（僅 18 行 diff）
├── overlay/
│   └── src/
│       ├── LKMs/
│       │   ├── eNetSTL/ext_hash_simd_bit.h              # 新 API 實作本體（獨立標頭檔減少多人合併衝突）
│       │   └── exp_bf/                                  # Phase 2：Kernel LKM Bloom Filter（詳見 BLOOM_FILTER_NF.md）
│       └── bpf_kern/
│           ├── test_hash_simd_bit/
│           │   ├── test_hash_simd_bit.c                 # 層次 1 & 2：API 功能+位元一致+邊界單元測試
│           │   ├── micro_hash_bit_ebpf.c                # 層次 3：單 API 微基準（純 eBPF 軟體對照組 + noop）
│           │   └── micro_hash_bit_enetstl.c             # 層次 3：單 API 微基準（eNetSTL AVX2 kfunc）
│           └── exp_bf/                                  # Phase 2：4 模式完整 Bloom Filter NF（詳見 BLOOM_FILTER_NF.md）
├── configs/
│   ├── micro_hash_simd_bit_set.conf                     # Phase 1：單 API Set bits 壓測設定（k=2/4/6/8）
│   ├── micro_hash_simd_bit_test.conf                    # Phase 1：單 API Lookup Hit 壓測設定（k=2/4/6/8）
│   ├── exp_bf_set.conf                                  # Phase 2：完整 Bloom Filter Insert 壓測設定（4 模式）
│   └── exp_bf_test.conf                                 # Phase 2：完整 Bloom Filter Lookup Hit 壓測設定（4 模式）
└── results/
    ├── phase1_micro/                                    # Phase 1 實驗結果（單 API 微基準）
    │   ├── micro_hash_simd_bit_set_std.csv
    │   ├── micro_hash_simd_bit_set_std_comparison.png
    │   ├── micro_hash_simd_bit_set_std_throughput.png
    │   ├── micro_hash_simd_bit_set_std_processing_time.png
    │   ├── micro_hash_simd_bit_test_std.csv
    │   ├── micro_hash_simd_bit_test_std_comparison.png
    │   ├── micro_hash_simd_bit_test_std_throughput.png
    │   └── micro_hash_simd_bit_test_std_processing_time.png
    └── phase2_bloom_filter/                             # Phase 2 實驗結果（4 模式完整 Bloom Filter NF）
        ├── exp_bf_set_std.csv
        ├── exp_bf_set_std_{comparison,throughput,processing_time}.png
        ├── exp_bf_test_std.csv
        └── exp_bf_test_std_{comparison,throughput,processing_time}.png
```

---

## 3. 編譯步驟（套用後於 Docker 容器執行）

```bash
# 1. 套用 patch 與 overlay（若本地 eNetSTL/ 已套用過會自動略過）
./hash_simd_bit/apply.sh ./eNetSTL

# 2. 在 enetstl-dev:v1 容器內重編 eNetSTL.ko 與全部 API 測試程式
#    （請將 /你的專案路徑 換成實際本機路徑）
docker run --rm \
  -v /你的專案路徑/eNetSTL:/root/enetstl \
  -v /你的專案路徑/bench_suite:/root/bench_suite \
  enetstl-dev:v1 /bin/bash -c '
    export PATH="/root/.cargo/bin:$PATH"
    cd /root/enetstl/src/LKMs/eNetSTL && \
      make -C /root/enetstl/linux M=$PWD LLVM=1 KCFLAGS="-Wno-error" KRUSTFLAGS="-A warnings" modules && \
    /root/bench_suite/build_bench.sh /root/enetstl test_hash_simd_bit
  '
```

---

## 4. 完整驗證步驟（QEMU/KVM Guest）

### 前置：啟動 QEMU 並將專案目錄提供給 Guest
以下為使用 **9p virtfs 共享目錄**的啟動範例（若組員環境不使用 9p，改用 `scp -P 2222` 將編譯產物 `eNetSTL.ko`、`bench_xdp`、`*.o` 與 `configs/*.conf` 複製進 VM，並將下方 `/mnt/...` 換成實際路徑即可）：

```bash
# Host 端啟動 QEMU/KVM（-cpu host 透傳 AVX2/SSE4.2/BMI）
qemu-system-x86_64 \
  --enable-kvm -cpu host -m 4G -smp 4 \
  -kernel /你的專案路徑/eNetSTL/linux/arch/x86/boot/bzImage \
  -append "root=/dev/vda1 rw console=ttyS0 nokaslr" \
  -drive file=rootfs.qcow2,format=qcow2,if=virtio \
  -drive file=seed.iso,format=raw,if=virtio \
  -virtfs local,path=/你的專案路徑/eNetSTL,mount_tag=enetstl,security_model=mapped-xattr \
  -virtfs local,path=/你的專案路徑/bench_suite,mount_tag=bench_suite,security_model=mapped-xattr \
  -virtfs local,path=/你的專案路徑/hash_simd_bit,mount_tag=hash_simd_bit,security_model=mapped-xattr \
  -netdev user,id=net0,hostfwd=tcp::2222-:22 \
  -device virtio-net-pci,netdev=net0 \
  -nographic
```

登入 VM（例如 `ubuntu` / `123456`）後掛載共享目錄：
```bash
sudo mkdir -p /mnt/enetstl /mnt/bench_suite /mnt/hash_simd_bit
sudo mount -t 9p -o trans=virtio enetstl /mnt/enetstl
sudo mount -t 9p -o trans=virtio bench_suite /mnt/bench_suite
sudo mount -t 9p -o trans=virtio hash_simd_bit /mnt/hash_simd_bit
```

### 層次 1 & 2：模組載入、Verifier 驗證與 5 項功能自我檢查
```bash
# 1. 載入新版 eNetSTL.ko（註冊 bpf_hash_simd_bit_{set,test} 至 XDP BTF）
sudo insmod /mnt/enetstl/src/LKMs/eNetSTL/eNetSTL.ko

# 2. 執行單元測試（5 項全過會印出 rx_delta=1 (retval=2) [XDP_PASS]；失敗為 retval=0）
sudo /mnt/bench_suite/bin/bench_xdp \
  /mnt/enetstl/install/bpf_kern_objs/test_hash_simd_bit.o 1 1 0

# 3. 卸載模組（等 1 秒讓 BPF RCU 釋放引用）
sleep 1 && sudo rmmod eNetSTL
```
測試涵蓋：(1) 空 bitmap 查詢必回傳 `0`；(2) `set(pkt1, k=8)` 後 `test(pkt1, k=8)` 必回傳 `1`；(3) 未插入 `pkt2` 必回傳 `0`；(4) 與純軟體 `xxh32()` 交叉比對全部 8 個 bit 位元 100% 一致；(5) `hash_num=0/9` 與非 2 次方長度 `12` 皆安全回傳 `-EINVAL`。

### 層次 3：單 API 純運算微基準（對應論文 §6.4 Table 2 Performance Breakdown）
不含 `parse_pkt_5tuple` 封包解析，直接比較「純 eBPF 軟體迴圈」與「`bpf_hash_simd_bit_{set,test}` AVX2 kfunc」：
```bash
# 1. Set bits 微基準 (k = 2, 4, 6, 8；2M pkts x 5 trials)
sudo /mnt/bench_suite/run_bench.sh \
  /mnt/hash_simd_bit/configs/micro_hash_simd_bit_set.conf /mnt/enetstl 2000000 5 0

# 2. Lookup Hit 微基準 (k = 2, 4, 6, 8；2M pkts x 5 trials)
sudo /mnt/bench_suite/run_bench.sh \
  /mnt/hash_simd_bit/configs/micro_hash_simd_bit_test.conf /mnt/enetstl 2000000 5 0

# 3. 無雜湊空迴圈基準（量測 BPF_PROG_TEST_RUN + per-CPU map lookup 固定底噪）
sudo taskset -c 1 /mnt/bench_suite/bin/bench_xdp \
  /mnt/enetstl/install/bpf_kern_objs/micro_hash_bit_ebpf.o 2000000 5 0 xdp_baseline_noop
```

### 繪製層次 3 圖表（回到 Host 執行）
```bash
python3 bench_suite/plot_bench.py \
  bench_suite/results/micro_hash_simd_bit_set_std.csv \
  --config hash_simd_bit/configs/micro_hash_simd_bit_set.conf

python3 bench_suite/plot_bench.py \
  bench_suite/results/micro_hash_simd_bit_test_std.csv \
  --config hash_simd_bit/configs/micro_hash_simd_bit_test.conf
```

---

## 5. 實驗結果與技術分析

測試環境：QEMU/KVM（`--enable-kvm -cpu host`）、Linux 6.6.0（Rust + Custom Map）、AMD Ryzen 7 5800H、`taskset -c 1` 單核心固定、`BPF_PROG_TEST_RUN`（2M pkts × 5 trials）。

### 5.1 層次 1 & 2 驗證與空基準結果
- **功能、位元一致性與安全邊界測試**：`test_hash_simd_bit.o` 一次通過全部 5 項檢查（`rx_delta=1`, `retval=2 [XDP_PASS]`），`insmod`/`rmmod` 無任何核心錯誤。
- **固定底噪基準（`xdp_baseline_noop`）**：**`7.00 ± 0.00 ns/pkt`**（`142.86 Mpps`），用於下方扣除固定開銷以估算純演算法耗時。

### 5.2 層次 3：Lookup Hit（`bpf_hash_simd_bit_test`）實測結果

| Hash 數 $k$ | 純 eBPF（總耗時 / 扣底純演算法） | eNetSTL AVX2（總耗時 / 扣底純演算法） | 總吞吐量提升 | 純演算法加速比 |
| :---------: | :------------------------------: | :-----------------------------------: | :----------: | :------------: |
|    **2**    |    16.00 ± 0.00 ns（9.00 ns）    |      17.00 ± 0.00 ns（10.00 ns）      |    -5.9%     |     0.90×      |
|    **4**    |   26.60 ± 0.55 ns（19.60 ns）    |    **18.80 ± 0.45 ns（11.80 ns）**    |  **+41.5%**  |   **1.66×**    |
|    **6**    |   34.00 ± 0.00 ns（27.00 ns）    |    **19.40 ± 0.55 ns（12.40 ns）**    |  **+75.3%**  |   **2.18×**    |
|    **8**    |   45.00 ± 0.71 ns（38.00 ns）    |    **21.80 ± 0.45 ns（14.80 ns）**    | **+106.4%**  |   **2.57×**    |

![Lookup Hit Microbenchmark](results/phase1_micro/micro_hash_simd_bit_test_std_comparison.png)

### 5.3 層次 3：Set Bits（`bpf_hash_simd_bit_set`）實測與優化前後對比

| Hash 數 $k$ | 優化前 eNetSTL<br>（無條件寫入） | **優化後 eNetSTL**<br>（test-before-set，總 / 純演算法） | 優化後純 eBPF<br>（test-before-set，總 / 純演算法） | 優化後總吞吐量提升 | 純演算法加速比 |
| :---------: | :------------------------------: | :------------------------------------------------------: | :-------------------------------------------------: | :----------------: | :------------: |
|    **2**    |             23.80 ns             |              **16.40 ± 0.55 ns**（9.40 ns）              |             16.20 ± 0.45 ns（9.20 ns）              |       -1.2%        |     0.98×      |
|    **4**    |             29.80 ns             |             **18.80 ± 0.45 ns**（11.80 ns）              |             27.20 ± 0.84 ns（20.20 ns）             |     **+44.7%**     |   **1.71×**    |
|    **6**    |             35.60 ns             |             **20.60 ± 0.55 ns**（13.60 ns）              |             36.00 ± 0.00 ns（29.00 ns）             |     **+74.8%**     |   **2.13×**    |
|    **8**    |             30.00 ns             |             **24.80 ± 0.84 ns**（17.80 ns）              |             45.20 ± 1.10 ns（38.20 ns）             |     **+82.4%**     |   **2.15×**    |

![Set Bits Microbenchmark](results/phase1_micro/micro_hash_simd_bit_set_std_comparison.png)

### 5.4 關鍵發現與兩項深度驗證

1. **驗證論文「`k <= 2` 改用 `hw_hash_crc`、`k >= 4` 啟用 AVX2 SIMD」的切換門檻（呼應論文 §5.2 Listing 4 & §6.2）**：
   - 在本實驗刻意於 `k = 2` 也強制呼叫 AVX2 kfunc，結果顯示 Set（-1.2%）與 Test（-5.9%）皆略遜或持平純軟體 `xxh32`。
   - 根因在於 AVX2 256-bit `xxh32_avx2_pkt5()` 固定算滿 8 個通道，外加 kfunc 呼叫、`vmovdqa` 與 `vzeroupper` 固定開銷（扣底約 9.5~10 ns），在 `k = 2` 時浪費了 75% 的 SIMD 算力；而自 `k = 4` 起 8 路平行優勢全面展現，至 `k = 8` 時總吞吐量分別提升 **+82.4%（Set）** 與 **+106.4%（Lookup Hit，純演算法達 2.57×）**。這組數據從實驗面直接證明了論文在 `k <= 2` 改用 SSE4.2 `hw_hash_crc` 的設計必要性。
2. **透過 `objdump -d` 定位並解決微架構 Store Queue 壅塞（test-before-set 優化驗證）**：
   - 初版 `hash_simd_bit_set` 無條件執行 `WRITE_ONCE(bitmap[word_idx], READ_ONCE(...) | mask)`，經 `objdump -d` 反組譯確認 Clang 編成直接對記憶體做的 Read-Modify-Write 指令 `or %rdx, (%rsi,%rax,1)`；在高速重複熱流測試下造成 AMD Zen 3 Store Queue / Store-to-Load Forwarding 壅塞，使 `k = 6` 高達 `35.6 ns`（反常地比只讀的 `test` 慢了 16 ns）。
   - 將 **test-before-set**（`if ((word & mask) == 0)` 才寫回）**公平地同時套用於 eNetSTL 與純 eBPF 對照版**後，eNetSTL 在 `k = 6` 由 `35.6 ns` 驟降至 **`20.6 ns`（加速 42%）**，各 $k$ 值恢復平滑單調成長且與 `test` 表現完全一致。
