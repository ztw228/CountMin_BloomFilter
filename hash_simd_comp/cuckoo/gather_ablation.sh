#!/usr/bin/env bash
# Ablation: is vpgatherdd the reason the AVX2 probe loses on hits?
# Builds a copy of hsc_avx2.c whose signature loads are scalar (the rest is
# unchanged), checks it with the unit test, then runs the user-space
# microbenchmark REPS times for both builds, interleaved, pinned to CPU.
#
#   cuckoo/gather_ablation.sh [results_dir]   -> gather_ablation.csv
set -euo pipefail
ROOT=$(cd "$(dirname "$0")" && pwd)
OUT=${1:-$ROOT/../results}
HSC=$(cd "$ROOT/../api/enetstl_hash_simd_comp" && pwd)
CPU=${CPU:-1}
REPS=${REPS:-3}
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

python3 - "$HSC" "$TMP/nogather.c" <<'EOF'
import sys
hsc, dst = sys.argv[1], sys.argv[2]
s = open(f"{hsc}/hsc_avx2.c").read()
old = """	slots = _mm256_mask_i32gather_epi32(zero, (const int *)table, off,
					    active, 1);"""
new = """	{ /* ablation: scalar loads instead of vpgatherdd */
		__u32 o[8], v[8] = { 0 };
		_mm256_storeu_si256((__m256i *)o, off);
		for (__u32 i = 0; i < d; i++)
			v[i] = *(const __u32 *)((const __u8 *)table + o[i]);
		slots = _mm256_loadu_si256((const __m256i *)v);
	}"""
assert s.count(old) == 1
s = s.replace(old, new)
s = s.replace('#include "../enetstl_hash_simd_bit/', f'#include "{hsc}/../enetstl_hash_simd_bit/')
s = s.replace('#include "hash_simd_comp_core.h"', f'#include "{hsc}/hash_simd_comp_core.h"')
open(dst, "w").write(s)
EOF

make -C "$HSC" test/test_hash_simd_comp >/dev/null
gcc -O2 -mavx2 -I"$HSC" -o "$TMP/t_nogather" "$HSC/test/test_hash_simd_comp.c" "$TMP/nogather.c" -lm
"$TMP/t_nogather" | tail -1

echo "probe,rep,mode,d,workload,ns_per_lookup" >"$OUT/gather_ablation.csv"
for rep in $(seq 1 "$REPS"); do
	for b in gather nogather; do
		bin=$HSC/test/test_hash_simd_comp
		[ "$b" = nogather ] && bin=$TMP/t_nogather
		taskset -c "$CPU" "$bin" --bench | tail -n +2 | sed "s/^/$b,$rep,/" >>"$OUT/gather_ablation.csv"
	done
done
echo "wrote $OUT/gather_ablation.csv"
