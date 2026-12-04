# 在 GCP 上從零架設與小組相同的 eNetSTL 實驗環境

目的：在沒有 x86 Linux 筆電的情況下，用一台 GCP VM 取代老哥的 Ubuntu host，架出**同一套軟體環境**：

| 層級 | 小組環境 | 本腳本 |
| --- | --- | --- |
| Host | Ubuntu 24.04 筆電 | GCP n2-standard-8（Intel，開巢狀虛擬化）Ubuntu 24.04 |
| Guest | QEMU/KVM `-cpu host`，Ubuntu 22.04 Cloud Image | 相同 |
| Guest kernel | Linux 6.6 + 作者 3 個 patch + `RUST` / `BPF_CUSTOM_MAP` / `DEBUG_INFO_BTF` / `9P_FS` | 相同 |
| 編譯容器 | `enetstl-dev:v1`（作者 Docker） | 作者的 `chonepieceyb/enetstl:v0.1` + 編 kernel 需要的工具，命名為 `enetstl-dev:v1` |
| 測試框架 | `bench_suite`（BPF_PROG_TEST_RUN） | 相同 |

差別只有 CPU 硬體（GCP 的 Intel Xeon vs. 老哥的 Ryzen 5800H），報告中要註明。

## 步驟

| 順序 | 在哪裡執行 | 指令 | 大約時間 |
| --- | --- | --- | --- |
| 0 | 你的 Mac | `bash 00_create_vm_on_mac.sh` | 5 分 |
| 1 | GCP VM | `bash 10_host_setup.sh` | 15～20 分（主要是建容器、裝 pahole 與 bindgen） |
| 2 | GCP VM | `bash 20_build_kernel.sh` | 30～60 分 |
| 3 | GCP VM | `bash 30_make_guest.sh` | 3 分 |
| 4 | GCP VM | `bash 40_build_enetstl.sh` | 5～10 分 |
| 5 | GCP VM | `bash 50_start_guest.sh`（開機後以 ubuntu／ubuntu 登入）＝手動模式 | 1 分 |
| 6 | QEMU Guest | 掛載後執行 `60_in_guest_run_all.sh`（全部實驗）或 `61_guest_reduce_only.sh`（只跑 reduce_simd） | 10～20 分 |
| 5'+6' | GCP VM | **自動模式（實際使用）**：`tmux new -d -s fin 'bash ~/work/reduce_simd/gcp/finish_all.sh'`，以 ssh 進 Guest 跑 LRU 實驗並畫圖到 `~/work/final_results` | 5～10 分 |

第 6 步會先跑一次老哥的 **Count-min Sketch（exp5）**，用來確認環境正確：趨勢應與他的結果相符（純 eBPF 隨 Hash 數變慢、eNetSTL 大致持平）。確認後再跑 reduce_simd。

## 實際跑過的注意事項

已在 GCP（asia-east1-b，Spot n2-standard-8）完整跑過，遇到的狀況：

1. pahole 的 GitHub 鏡像沒有 `v1.25` tag，已改用 `v1.24`。
2. kernel 沒開 squashfs，Guest 裡的 snap 會一直掛載失敗並拖慢開機；開機參數加 `systemd.mask=snapd.*` 停用即可（已寫進腳本）。
3. 不要依賴 cloud-init 的 `runcmd` 跑實驗：它只在第一次開機執行一次。改用 `finish_all.sh` 以 ssh（`sshpass`，帳密 ubuntu／ubuntu）進 Guest 執行。
4. Spot VM 可能被 GCP 收回；狀態變成 TERMINATED 時重新 `gcloud compute instances start` 即可，磁碟內容不會遺失。

**省錢**：不用時 `gcloud compute instances stop enetstl-vm --zone=asia-east1-b`；全部做完後可刪除 VM。
