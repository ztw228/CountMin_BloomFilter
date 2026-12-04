#pragma once

/*
 * reduce_simd - AVX2 parallel min/max reduction (with arg-index) for eNetSTL
 * (EuroSys '25 Table 2: reduce_simd, used by HeavyKeeper / CSS / HSS /
 * LRU-style eviction). Listed in the paper but missing from the open-source
 * repository at upstream commit 1399664.
 *
 * Provides (u32 elements, unsigned compare):
 *   reduce_min_u32(arr, n) / reduce_max_u32(arr, n)
 *
 * Return value is packed into one u64 so the BPF side needs no out-pointer:
 *   bits  0..31 : the min / max value
 *   bits 32..63 : index of its FIRST occurrence
 *   REDUCE_SIMD_ERR (all ones) on invalid input (NULL, n == 0, n too large)
 *
 * Algorithm (2 passes, both vectorised):
 *   pass 1: vertical _mm256_{min,max}_epu32 over 8-lane vectors with two
 *           independent accumulators (16 elements / iteration), then a
 *           3-step horizontal reduction (permute2x128 + 2 x shuffle_epi32),
 *           scalar tail for n % 8.
 *   pass 2: broadcast the result, cmpeq_epi32 + movemask_ps + tzcnt to find
 *           the first matching lane (early exit), scalar tail.
 *
 * Like the rest of eNetSTL (cmp_alg.h, popcnt), AVX2 is used directly from
 * the kfunc without kernel_fpu_begin()/end(); the module is built with
 * -mavx2 -mbmi (see eNetSTL/Makefile).
 */

#ifndef REDUCE_SIMD_USERSPACE_TEST
#include "common.h"
#endif

#define REDUCE_SIMD_MAX_BYTES 4096U /* 1024 x u32 safety cap */
#define REDUCE_SIMD_MAX_ELEMS (REDUCE_SIMD_MAX_BYTES / 4U)
#define REDUCE_SIMD_ERR (~0ULL)

#define REDUCE_SIMD_PACK(idx, val) (((u64)(idx) << 32) | (u64)(u32)(val))

#define __REDUCE_LT(a, b) ((a) < (b))
#define __REDUCE_GT(a, b) ((a) > (b))

#define __DEFINE_REDUCE_SIMD_U32(NAME, VOP, BETTER)                            \
	static inline __attribute__((always_inline)) u64 NAME(const u32 *a,   \
							      u32 n)          \
	{                                                                      \
		u32 i, best;                                                   \
                                                                               \
		if (unlikely(!a || n == 0 || n > REDUCE_SIMD_MAX_ELEMS))       \
			return REDUCE_SIMD_ERR;                                \
                                                                               \
		/* ---- pass 1: find the min / max value ---- */               \
		if (n >= 8) {                                                  \
			__m256i v0 = _mm256_loadu_si256((const __m256i_u *)a); \
			__m256i v1 = v0;                                       \
                                                                               \
			for (i = 8; i + 16 <= n; i += 16) {                    \
				v0 = VOP(v0, _mm256_loadu_si256(               \
						     (const __m256i_u *)(a + i))); \
				v1 = VOP(v1, _mm256_loadu_si256(               \
						     (const __m256i_u *)(a + i + 8))); \
			}                                                      \
			if (i + 8 <= n) {                                      \
				v0 = VOP(v0, _mm256_loadu_si256(               \
						     (const __m256i_u *)(a + i))); \
				i += 8;                                        \
			}                                                      \
			v0 = VOP(v0, v1);                                      \
			v0 = VOP(v0, _mm256_permute2x128_si256(v0, v0, 0x01)); \
			v0 = VOP(v0, _mm256_shuffle_epi32(v0, 0x4E));         \
			v0 = VOP(v0, _mm256_shuffle_epi32(v0, 0xB1));         \
			best = (u32)_mm256_cvtsi256_si32(v0);                  \
		} else {                                                       \
			best = a[0];                                           \
			i = 1;                                                 \
		}                                                              \
		for (; i < n; i++)                                             \
			if (BETTER(a[i], best))                                \
				best = a[i];                                   \
                                                                               \
		/* ---- pass 2: index of the first occurrence ---- */          \
		{                                                              \
			const __m256i t = _mm256_set1_epi32((int)best);        \
                                                                               \
			for (i = 0; i + 8 <= n; i += 8) {                      \
				u32 m = (u32)_mm256_movemask_ps(               \
					_mm256_castsi256_ps(_mm256_cmpeq_epi32( \
						_mm256_loadu_si256(            \
							(const __m256i_u *)(a + i)), \
						t)));                          \
				if (m)                                         \
					return REDUCE_SIMD_PACK(               \
						i + __tzcnt_u32(m), best);     \
			}                                                      \
			for (; i < n; i++)                                     \
				if (a[i] == best)                              \
					return REDUCE_SIMD_PACK(i, best);      \
		}                                                              \
		return REDUCE_SIMD_ERR; /* unreachable */                      \
	}

__DEFINE_REDUCE_SIMD_U32(reduce_min_u32, _mm256_min_epu32, __REDUCE_LT)
__DEFINE_REDUCE_SIMD_U32(reduce_max_u32, _mm256_max_epu32, __REDUCE_GT)

/* Byte-size front end shared by the kfuncs (size must be a multiple of 4). */
static inline __attribute__((always_inline)) u64
reduce_min_u32_bytes(const void *mem, u32 size)
{
	if (unlikely(size & 3U))
		return REDUCE_SIMD_ERR;
	return reduce_min_u32((const u32 *)mem, size >> 2);
}

static inline __attribute__((always_inline)) u64
reduce_max_u32_bytes(const void *mem, u32 size)
{
	if (unlikely(size & 3U))
		return REDUCE_SIMD_ERR;
	return reduce_max_u32((const u32 *)mem, size >> 2);
}
