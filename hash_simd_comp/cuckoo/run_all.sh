#!/usr/bin/env bash
# d-ary cuckoo / hash_simd_comp experiment: build, load, unit test,
# user-space microbenchmark, then correctness + lookup throughput for every
# (load, d, table size).
#
#   cuckoo/run_all.sh [results_dir]       (default: ../results)
#
# Env overrides: DS_LO="2 3 4 7" DS_HI="3 4 7" LGS="12 16 20"
#                ROUNDS=30 REPEAT=1000000 CPU=1 SEED=20261206
set -euo pipefail
ROOT=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-$ROOT/../results}
DS_LO=${DS_LO:-"2 3 4 7"}
DS_HI=${DS_HI:-"3 4 7"}
LGS=${LGS:-"12 16 20"}
ROUNDS=${ROUNDS:-30}
REPEAT=${REPEAT:-1000000}
CPU=${CPU:-1}
SEED=${SEED:-20261206}
HSC=$ROOT/../api/enetstl_hash_simd_comp

mkdir -p "$OUT"
cd "$ROOT"
make all >"$OUT/build.log" 2>&1
make load >>"$OUT/build.log" 2>&1

bash ../scripts/env_info.sh >"$OUT/env.txt" 2>&1
echo "params: DS_LO=$DS_LO (load 0.40) DS_HI=$DS_HI (load 0.80) LGS=$LGS ROUNDS=$ROUNDS REPEAT=$REPEAT CPU=$CPU SEED=$SEED" >>"$OUT/env.txt"

echo "== unit test (+ load-factor table) and user-space microbenchmark (CPU $CPU)"
taskset -c "$CPU" "$HSC/test/test_hash_simd_comp" --load-csv "$OUT/load_factor.csv" >"$OUT/unit_test.txt" 2>&1
tail -1 "$OUT/unit_test.txt"
taskset -c "$CPU" "$HSC/test/test_hash_simd_comp" --bench >"$OUT/microbench.csv"

rm -f "$OUT/correctness.csv" "$OUT/bench.csv" "$OUT/run.log"
run_cfg() { # load_pm d lg
	echo "== load=$1 d=$2 slots=2^$3  ($(date +%T))"
	sudo "$ROOT/build/cuckoo_testrun" --objdir "$ROOT/build/bpf" --load "$1" \
		--d "$2" --lg "$3" --outdir "$OUT" --rounds "$ROUNDS" \
		--repeat "$REPEAT" --cpu "$CPU" --seed $((SEED + $1 * 1000 + $2 * 100 + $3)) \
		2>&1 | tee -a "$OUT/run.log"
}
for lg in $LGS; do
	for d in $DS_LO; do run_cfg 400 "$d" "$lg"; done
	for d in $DS_HI; do run_cfg 800 "$d" "$lg"; done
done
sudo chown -R "$(id -u):$(id -g)" "$OUT"
sudo dmesg | grep -E 'enetstl_hash_simd_comp|WARNING' >"$OUT/dmesg.txt" || true
echo "done: $OUT"
