// SPDX-License-Identifier: GPL-2.0
/*
 * hsc_avx2.c - AVX2 probe of hash_simd_comp. The ONLY translation unit of
 * this API compiled with -mavx2; the caller (hash_simd_comp_core.h) wraps
 * hsc_probe_avx2() in kernel_fpu_begin()/kernel_fpu_end(). No vector type
 * crosses the function boundary.
 *
 * Steps, all in ymm registers:
 *   1. h      = XXH32(key) under hsc_seeds[0..7]     (8 lanes, one batch)
 *   2. idx    = h & (N - 1)                          (candidate slots)
 *   3. sig    = broadcast(h[7]), 0 -> 1
 *   4. slots  = gather32(table + idx * slot_sz)      (lanes < d only)
 *   5. match  = movemask(slots == sig) & active
 *      empty  = movemask(slots == 0)   & active
 * Full-key comparison of the (rare) signature matches is done by the caller
 * after kernel_fpu_end(), so the FPU section stays short.
 *
 * Built in user space too, for the unit test.
 */
#ifdef __KERNEL__
#include <linux/types.h>
#ifdef __clang__
#define __MM_MALLOC_H
#else
#define _MM_MALLOC_H_INCLUDED
#endif
#else
#include <linux/types.h>
#endif

#include <immintrin.h>

#include "../enetstl_hash_simd_bit/bloom_hash_scalar.h"
#include "../enetstl_hash_simd_bit/hsb_xxh32_avx2.h"
#include "hash_simd_comp_core.h"

void hsc_probe_avx2(const void *key, __u32 len, const void *table,
		    __u32 idx_mask, __u32 slot_sz, __u32 d,
		    struct hsc_probe *out)
{
	const __m256i zero = _mm256_setzero_si256();
	const __m256i lane = _mm256_setr_epi32(0, 1, 2, 3, 4, 5, 6, 7);
	__m256i h, idx, off, sig, active, slots, eq;

	h = hsb_xxh32_x8_vec(key, len,
			     _mm256_loadu_si256((const __m256i *)hsc_seeds));

	idx = _mm256_and_si256(h, V_SET1(idx_mask));
	/* idx * slot_sz < 2^30: fits the signed 32-bit gather offsets */
	off = _mm256_mullo_epi32(idx, V_SET1(slot_sz));

	sig = _mm256_permutevar8x32_epi32(h, V_SET1(HSC_SIG_LANE));
	sig = _mm256_sub_epi32(sig, _mm256_cmpeq_epi32(sig, zero)); /* 0 -> 1 */

	active = _mm256_cmpgt_epi32(V_SET1(d), lane); /* lanes 0..d-1 */
	slots = _mm256_mask_i32gather_epi32(zero, (const int *)table, off,
					    active, 1);

	eq = _mm256_and_si256(_mm256_cmpeq_epi32(slots, sig), active);
	out->match = (__u32)_mm256_movemask_ps(_mm256_castsi256_ps(eq));
	eq = _mm256_and_si256(_mm256_cmpeq_epi32(slots, zero), active);
	out->empty = (__u32)_mm256_movemask_ps(_mm256_castsi256_ps(eq));

	_mm256_storeu_si256((__m256i *)out->idx, idx);
	out->sig = (__u32)_mm256_extract_epi32(sig, 0);
}
