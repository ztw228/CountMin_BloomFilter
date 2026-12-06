#pragma once

/*
 * hash_simd_bit - SIMD multi-hash + bitmap set / test for eNetSTL
 * (EuroSys '25 Table 2: hash_simd_bit, the core of Bloom Filter style NFs).
 * Listed in the paper but missing from the open-source repository at
 * upstream commit 1399664.
 *
 * One call does the whole per-key Bloom work:
 *   1. 8 xxh32 hashes of the 13-byte pkt_5tuple in parallel (AVX2, reuses
 *      xxh32_avx2_pkt5() + SEEDS_VEC from hash_alg_post.h, i.e. exactly the
 *      same hash values as bpf_hash_smid_cnt_u32 and the scalar xxh32 in eBPF);
 *   2. hash -> bit position -> (word index, bit mask) for all 8 lanes with
 *      vector and / shift / sllv;
 *   3. test : one AVX2 masked gather of the k words + cmpeq + movemask
 *      (branch-free, no early exit);
 *      set  : AVX2 has no scatter, so the k (word, mask) pairs are OR-ed in a
 *      short scalar loop. Returns how many bits were newly set.
 *
 * Bitmap layout: one shared bit array of nbits = bitmap_bytes * 8 bits
 * (classic Bloom filter, not partitioned), stored as u32 words,
 * bit p lives in word p >> 5, mask 1 << (p & 31).  nbits must be a power of
 * two so the position is hash & (nbits - 1) (same as the CMS column index).
 *
 * Only lanes 0..k-1 are used (k = hash_num, 1..8). The 8 hashes are always
 * computed: this is the "SIMD computes everything" property whose cost we
 * want to measure against scalar eBPF with early exit.
 *
 * Like the rest of eNetSTL (hash_alg_post.h, cmp_alg.h), AVX2 is used from
 * the kfunc without kernel_fpu_begin()/end().
 */

#ifndef HASH_SIMD_BIT_USERSPACE_TEST
#include "common.h"
#include "xxhash_simd.h"
#endif

#define HASH_SIMD_BIT_MIN_BYTES 4U
#define HASH_SIMD_BIT_MAX_BYTES (1U << 20) /* 8 Mbit safety cap */
#define HASH_SIMD_BIT_MAX_K 8U
#define HASH_SIMD_BIT_ERR (~0U)

static inline __attribute__((always_inline)) int
hash_simd_bit_args_ok(u32 bytes, u32 k)
{
	return k >= 1 && k <= HASH_SIMD_BIT_MAX_K &&
	       bytes >= HASH_SIMD_BIT_MIN_BYTES &&
	       bytes <= HASH_SIMD_BIT_MAX_BYTES && (bytes & (bytes - 1)) == 0;
}

/* lanes -> word index (vector) and bit mask (vector) */
static inline __attribute__((always_inline)) void
hash_simd_bit_pos(const struct pkt_5tuple *buf, const __m256i *seeds_vec,
		  u32 nbits, __m256i *widx, __m256i *bmask)
{
	const __m256i h = xxh32_avx2_pkt5(buf, seeds_vec);
	const __m256i pos = _mm256_and_si256(h, _mm256_set1_epi32(nbits - 1));

	*widx = _mm256_srli_epi32(pos, 5);
	*bmask = _mm256_sllv_epi32(_mm256_set1_epi32(1),
				   _mm256_and_si256(pos, _mm256_set1_epi32(31)));
}

/* lane i active iff i < k */
static inline __attribute__((always_inline)) __m256i hash_simd_bit_lanes(u32 k)
{
	return _mm256_cmpgt_epi32(_mm256_set1_epi32((int)k),
				  _mm256_setr_epi32(0, 1, 2, 3, 4, 5, 6, 7));
}

/*
 * Set the k bits of @buf. Returns the number of bits that were 0 before
 * (0 => the key was (probably) already present), or HASH_SIMD_BIT_ERR.
 */
static inline __attribute__((always_inline)) u32
hash_simd_bit_set(const struct pkt_5tuple *buf, const __m256i *seeds_vec,
		  u32 *bitmap, u32 bytes, u32 k)
{
	u32 w[8] __attribute__((aligned(32)));
	u32 m[8] __attribute__((aligned(32)));
	u32 i, newbits = 0;
	__m256i widx, bmask;

	if (unlikely(!buf || !bitmap || !hash_simd_bit_args_ok(bytes, k)))
		return HASH_SIMD_BIT_ERR;

	hash_simd_bit_pos(buf, seeds_vec, bytes << 3, &widx, &bmask);
	_mm256_store_si256((__m256i *)w, widx);
	_mm256_store_si256((__m256i *)m, bmask);

	for (i = 0; i < k; i++) {
		u32 old = bitmap[w[i]];

		newbits += (old & m[i]) == 0;
		bitmap[w[i]] = old | m[i];
	}
	return newbits;
}

/*
 * Returns 1 if all k bits of @buf are set ("maybe present"), 0 if at least
 * one is clear ("definitely absent"), or HASH_SIMD_BIT_ERR.
 */
static inline __attribute__((always_inline)) u32
hash_simd_bit_test(const struct pkt_5tuple *buf, const __m256i *seeds_vec,
		   const u32 *bitmap, u32 bytes, u32 k)
{
	__m256i widx, bmask, lanes, words, hit;
	u32 mask;

	if (unlikely(!buf || !bitmap || !hash_simd_bit_args_ok(bytes, k)))
		return HASH_SIMD_BIT_ERR;

	hash_simd_bit_pos(buf, seeds_vec, bytes << 3, &widx, &bmask);
	lanes = hash_simd_bit_lanes(k);
	/* inactive lanes are not loaded and read back as 0 */
	words = _mm256_mask_i32gather_epi32(_mm256_setzero_si256(),
					    (const int *)bitmap, widx, lanes, 4);
	hit = _mm256_cmpeq_epi32(_mm256_and_si256(words, bmask), bmask);
	/* a lane counts as hit if its bit is set OR it is inactive */
	hit = _mm256_or_si256(hit, _mm256_xor_si256(lanes, _mm256_set1_epi32(-1)));
	mask = (u32)_mm256_movemask_ps(_mm256_castsi256_ps(hit));
	return mask == 0xFFU;
}

/*
 * Variant of hash_simd_bit_test without the gather (ablation / v2): the
 * positions are still computed for 8 lanes with AVX2, but the k words are
 * read with scalar loads and the loop stops at the first clear bit.
 * Same return values as hash_simd_bit_test.
 */
static inline __attribute__((always_inline)) u32
hash_simd_bit_test_scalar(const struct pkt_5tuple *buf,
			  const __m256i *seeds_vec, const u32 *bitmap,
			  u32 bytes, u32 k)
{
	u32 w[8] __attribute__((aligned(32)));
	u32 m[8] __attribute__((aligned(32)));
	__m256i widx, bmask;
	u32 i;

	if (unlikely(!buf || !bitmap || !hash_simd_bit_args_ok(bytes, k)))
		return HASH_SIMD_BIT_ERR;

	hash_simd_bit_pos(buf, seeds_vec, bytes << 3, &widx, &bmask);
	_mm256_store_si256((__m256i *)w, widx);
	_mm256_store_si256((__m256i *)m, bmask);
	for (i = 0; i < k; i++)
		if (!(bitmap[w[i]] & m[i]))
			return 0;
	return 1;
}

/* Hash-only helper (ablation): the 8 xxh32 lanes, so BPF can do the
 * bit work itself (with early exit). */
static inline __attribute__((always_inline)) void
hash_simd_u32x8(const struct pkt_5tuple *buf, const __m256i *seeds_vec,
		u32 *out)
{
	_mm256_storeu_si256((__m256i_u *)out, xxh32_avx2_pkt5(buf, seeds_vec));
}
