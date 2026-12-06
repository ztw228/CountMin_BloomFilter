/* SPDX-License-Identifier: GPL-2.0 */
/*
 * hsb_xxh32_avx2.h - XXH32 of one key under 8 seeds at once, one seed per
 * 32-bit lane of a ymm register; the result stays in a register.
 *
 * Include ONLY from translation units compiled with -mavx2 (hsb_avx2.c,
 * ../enetstl_hash_simd_comp/hsc_avx2.c), after <immintrin.h> and
 * bloom_hash_scalar.h. Callers must be inside kernel_fpu_begin()/end().
 */
#ifndef HSB_XXH32_AVX2_H
#define HSB_XXH32_AVX2_H

#define V_SET1(x) _mm256_set1_epi32((int)(x))
#define V_ROTL(x, r) \
	_mm256_or_si256(_mm256_slli_epi32((x), (r)), _mm256_srli_epi32((x), 32 - (r)))

static inline __attribute__((always_inline)) __m256i
hsb_round(__m256i acc, __u32 input)
{
	/* input is the same for every lane: multiply once in scalar, broadcast */
	acc = _mm256_add_epi32(acc, V_SET1(input * BLOOM_XXH_P2));
	acc = V_ROTL(acc, 13);
	return _mm256_mullo_epi32(acc, V_SET1(BLOOM_XXH_P1));
}

/* lane i = XXH32(key, len, seed lane i of s) */
static inline __attribute__((always_inline)) __m256i
hsb_xxh32_x8_vec(const void *key, __u32 len, __m256i s)
{
	const __u8 *p = (const __u8 *)key;
	const __u8 *b_end = p + len;
	__m256i h;

	if (len >= 16) {
		const __u8 *limit = b_end - 16;
		__m256i v1 = _mm256_add_epi32(s, V_SET1(BLOOM_XXH_P1 + BLOOM_XXH_P2));
		__m256i v2 = _mm256_add_epi32(s, V_SET1(BLOOM_XXH_P2));
		__m256i v3 = s;
		__m256i v4 = _mm256_sub_epi32(s, V_SET1(BLOOM_XXH_P1));

		do {
			v1 = hsb_round(v1, bloom_read32(p));
			v2 = hsb_round(v2, bloom_read32(p + 4));
			v3 = hsb_round(v3, bloom_read32(p + 8));
			v4 = hsb_round(v4, bloom_read32(p + 12));
			p += 16;
		} while (p <= limit);

		h = _mm256_add_epi32(
			_mm256_add_epi32(V_ROTL(v1, 1), V_ROTL(v2, 7)),
			_mm256_add_epi32(V_ROTL(v3, 12), V_ROTL(v4, 18)));
	} else {
		h = _mm256_add_epi32(s, V_SET1(BLOOM_XXH_P5));
	}

	h = _mm256_add_epi32(h, V_SET1(len));

	while (p + 4 <= b_end) {
		h = _mm256_add_epi32(h, V_SET1(bloom_read32(p) * BLOOM_XXH_P3));
		h = _mm256_mullo_epi32(V_ROTL(h, 17), V_SET1(BLOOM_XXH_P4));
		p += 4;
	}

	while (p < b_end) {
		h = _mm256_add_epi32(h, V_SET1((__u32)(*p) * BLOOM_XXH_P5));
		h = _mm256_mullo_epi32(V_ROTL(h, 11), V_SET1(BLOOM_XXH_P1));
		p++;
	}

	h = _mm256_xor_si256(h, _mm256_srli_epi32(h, 15));
	h = _mm256_mullo_epi32(h, V_SET1(BLOOM_XXH_P2));
	h = _mm256_xor_si256(h, _mm256_srli_epi32(h, 13));
	h = _mm256_mullo_epi32(h, V_SET1(BLOOM_XXH_P3));
	h = _mm256_xor_si256(h, _mm256_srli_epi32(h, 16));

	return h;
}

#endif /* HSB_XXH32_AVX2_H */
