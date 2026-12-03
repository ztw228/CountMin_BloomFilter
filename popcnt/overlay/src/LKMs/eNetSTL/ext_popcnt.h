#pragma once

#include <linux/errno.h>
#include "common.h"

/*
 * popcnt - Hardware-accelerated bit population count kfuncs for eNetSTL
 * (EuroSys '25 Table 2: ffs / popcnt, Bit Manipulation category).
 *
 * Provides:
 *   1. popcnt_u32(u32)                 - Single hardware POPCNT (32-bit)
 *   2. popcnt_u64(u64)                 - Single hardware POPCNT (64-bit)
 *   3. popcnt_mem(const void *, u64)   - Hybrid AVX2 vpshufb (>= 256 B) +
 *                                        4-way unrolled hardware POPCNT (< 256 B)
 *                                        for contiguous bitmaps of arbitrary byte size
 */

#define POPCNT_MEM_MAX_BYTES (1ULL << 20) /* 1 MiB safety cap */

static inline __attribute__((always_inline)) u32 popcnt_u32(u32 val)
{
	return (u32)__builtin_popcount(val);
}

static inline __attribute__((always_inline)) u32 popcnt_u64(u64 val)
{
	return (u32)__builtin_popcountll(val);
}

static inline __attribute__((always_inline)) __m256i
__popcnt_avx2_vec(__m256i v, __m256i lut, __m256i low_mask)
{
	__m256i lo = _mm256_and_si256(v, low_mask);
	__m256i hi = _mm256_and_si256(_mm256_srli_epi16(v, 4), low_mask);
	return _mm256_add_epi8(_mm256_shuffle_epi8(lut, lo),
			       _mm256_shuffle_epi8(lut, hi));
}

static inline __attribute__((always_inline)) int
popcnt_mem(const void *mem, u64 size)
{
	const u8 *p = (const u8 *)mem;
	u64 total = 0;

	if (unlikely(!mem || size > POPCNT_MEM_MAX_BYTES))
		return -EINVAL;
	if (unlikely(size == 0))
		return 0;

	/*
	 * Fast path for large bitmaps (>= 256 bytes): AVX2 vpshufb nibble lookup.
	 * Processes 256 bytes (8 x 32B vectors) per outer iteration; max per-byte
	 * accumulator is 8 * 8 = 64 <= 255 (no u8 overflow), then reduces via vpsadbw.
	 */
	if (size >= 256) {
		const __m256i lut = _mm256_setr_epi8(
			0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4,
			0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4);
		const __m256i low_mask = _mm256_set1_epi8(0x0f);
		const __m256i zero = _mm256_setzero_si256();
		__m256i acc = _mm256_setzero_si256();

		while (size >= 256) {
			__m256i local = _mm256_setzero_si256();

			local = _mm256_add_epi8(
				local,
				__popcnt_avx2_vec(
					_mm256_loadu_si256((const __m256i_u *)(p + 0)),
					lut, low_mask));
			local = _mm256_add_epi8(
				local,
				__popcnt_avx2_vec(
					_mm256_loadu_si256((const __m256i_u *)(p + 32)),
					lut, low_mask));
			local = _mm256_add_epi8(
				local,
				__popcnt_avx2_vec(
					_mm256_loadu_si256((const __m256i_u *)(p + 64)),
					lut, low_mask));
			local = _mm256_add_epi8(
				local,
				__popcnt_avx2_vec(
					_mm256_loadu_si256((const __m256i_u *)(p + 96)),
					lut, low_mask));
			local = _mm256_add_epi8(
				local,
				__popcnt_avx2_vec(
					_mm256_loadu_si256((const __m256i_u *)(p + 128)),
					lut, low_mask));
			local = _mm256_add_epi8(
				local,
				__popcnt_avx2_vec(
					_mm256_loadu_si256((const __m256i_u *)(p + 160)),
					lut, low_mask));
			local = _mm256_add_epi8(
				local,
				__popcnt_avx2_vec(
					_mm256_loadu_si256((const __m256i_u *)(p + 192)),
					lut, low_mask));
			local = _mm256_add_epi8(
				local,
				__popcnt_avx2_vec(
					_mm256_loadu_si256((const __m256i_u *)(p + 224)),
					lut, low_mask));

			acc = _mm256_add_epi64(acc, _mm256_sad_epu8(local, zero));
			p += 256;
			size -= 256;
		}

		total += (u64)_mm256_extract_epi64(acc, 0) +
			 (u64)_mm256_extract_epi64(acc, 1) +
			 (u64)_mm256_extract_epi64(acc, 2) +
			 (u64)_mm256_extract_epi64(acc, 3);
	}

	/* 4-way unrolled hardware POPCNT for remaining 32-byte chunks (< 256 B) */
	if (size >= 32) {
		u64 c0 = 0, c1 = 0, c2 = 0, c3 = 0;

		while (size >= 32) {
			u64 w0, w1, w2, w3;

			__builtin_memcpy(&w0, p + 0, sizeof(u64));
			__builtin_memcpy(&w1, p + 8, sizeof(u64));
			__builtin_memcpy(&w2, p + 16, sizeof(u64));
			__builtin_memcpy(&w3, p + 24, sizeof(u64));

			c0 += (u64)__builtin_popcountll(w0);
			c1 += (u64)__builtin_popcountll(w1);
			c2 += (u64)__builtin_popcountll(w2);
			c3 += (u64)__builtin_popcountll(w3);

			p += 32;
			size -= 32;
		}
		total += (c0 + c1) + (c2 + c3);
	}

	/* Remaining 8-byte words */
	while (size >= 8) {
		u64 w;

		__builtin_memcpy(&w, p, sizeof(u64));
		total += (u64)__builtin_popcountll(w);
		p += 8;
		size -= 8;
	}

	/* Remaining 1..7 tail bytes */
	if (size > 0) {
		u64 tail = 0;

		__builtin_memcpy(&tail, p, (size_t)size);
		total += (u64)__builtin_popcountll(tail);
	}

	return (int)total;
}
