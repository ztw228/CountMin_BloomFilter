/* SPDX-License-Identifier: GPL-2.0 */
/*
 * bloom_hash_scalar.h - single source of truth for the Bloom filter hash
 * family used by every implementation in this experiment:
 *
 *   - the eBPF NF            (compiled by clang -target bpf)
 *   - the in-kernel baseline (native kernel C, scalar)
 *   - hash_simd_bit          (scalar fallback + reference for the AVX2 path)
 *   - user-space unit tests / reference model
 *
 * Hash family: xxHash32 (XXH32) with BLOOM_MAX_HASH distinct seeds.
 * Hash i of a key is  XXH32(key, len, bloom_seeds[i]); its bit index in a
 * bitmap of m = 2^b bits is  hash & (m - 1).
 *
 * The first 8 seeds are the same as the first 8 seeds used by the eNetSTL
 * Count-min experiment (src/bpf_kern/exp5/ebpf_sk_cm_*.c); seeds 8..31 are the next 24
 * entries of that table (all 32 are pairwise distinct).
 *
 * Note: src/LKMs/eNetSTL/hash_alg_post.h repeats its first 8 seeds, so k > 8
 * with that table would yield duplicated hash functions. We do not use it.
 *
 * Types: only __u8/__u32/__u64 are used so that this header compiles with
 * vmlinux.h (BPF), <linux/types.h> (kernel) and <linux/types.h> (user space).
 */
#ifndef BLOOM_HASH_SCALAR_H
#define BLOOM_HASH_SCALAR_H

#define BLOOM_MAX_HASH 32
#define BLOOM_OP_TEST 0u
#define BLOOM_OP_SET 1u

/*
 * kfuncs take at most 5 arguments (BPF calling convention: R1-R5), so
 * nr_hash and op share the 5th argument: bits 0-7 nr_hash, bits 8-15 op,
 * bits 16-31 must be zero (reserved).
 */
#define BLOOM_HASH_OP(nr_hash, op) ((__u32)(nr_hash) | ((__u32)(op) << 8))
#define BLOOM_HASH_OP_NR(x) ((x) & 0xffu)
#define BLOOM_HASH_OP_OP(x) (((x) >> 8) & 0xffu)
#define BLOOM_HASH_OP_RSVD(x) ((x) >> 16)

#define BLOOM_XXH_P1 2654435761U
#define BLOOM_XXH_P2 2246822519U
#define BLOOM_XXH_P3 3266489917U
#define BLOOM_XXH_P4 668265263U
#define BLOOM_XXH_P5 374761393U

#ifndef BLOOM_INLINE
#define BLOOM_INLINE static inline __attribute__((always_inline))
#endif

static const __u32 bloom_seeds[BLOOM_MAX_HASH] = {
	0xec5853,  0xec5859,  0xec5861,  0xec587f,  0xec58a7,  0xec58b3,
	0xec58c7,  0xec58d1,  0xec58531, 0xec58592, 0xec58613, 0xec587f4,
	0xec58a75, 0xec58b36, 0xec58c77, 0xec58d18, 0xec58539, 0xec58510,
	0xec58611, 0xec58712, 0xec58a13, 0xec58b14, 0xec58c15, 0xec58d16,
	0xec58521, 0xec58522, 0xec58623, 0xec58724, 0xec58a25, 0xec58b26,
	0xec58c27, 0xec58d28,
};

BLOOM_INLINE __u32 bloom_rotl32(__u32 x, int r)
{
	return (x << r) | (x >> (32 - r));
}

/*
 * Little-endian 32-bit read. BLOOM_ALIGNED_READ may be defined by callers
 * that guarantee 4-byte aligned keys (the BPF programs do), which lets clang
 * emit one 32-bit load instead of four byte loads on the BPF target.
 * x86 and the x86 BPF JIT are little endian, so both forms agree.
 */
BLOOM_INLINE __u32 bloom_read32(const __u8 *p)
{
#ifdef BLOOM_ALIGNED_READ
	return *(const __u32 *)p;
#else
	__u32 v;
	__builtin_memcpy(&v, p, sizeof(v));
	return v;
#endif
}

BLOOM_INLINE __u32 bloom_xxh32_round(__u32 acc, __u32 input)
{
	acc += input * BLOOM_XXH_P2;
	acc = bloom_rotl32(acc, 13);
	return acc * BLOOM_XXH_P1;
}

/* Standard XXH32 (identical to lib/xxhash.c xxh32()). */
BLOOM_INLINE __u32 bloom_xxh32(const void *input, __u32 len, __u32 seed)
{
	const __u8 *p = (const __u8 *)input;
	const __u8 *b_end = p + len;
	__u32 h32;

	if (len >= 16) {
		const __u8 *limit = b_end - 16;
		__u32 v1 = seed + BLOOM_XXH_P1 + BLOOM_XXH_P2;
		__u32 v2 = seed + BLOOM_XXH_P2;
		__u32 v3 = seed + 0;
		__u32 v4 = seed - BLOOM_XXH_P1;

		do {
			v1 = bloom_xxh32_round(v1, bloom_read32(p));
			p += 4;
			v2 = bloom_xxh32_round(v2, bloom_read32(p));
			p += 4;
			v3 = bloom_xxh32_round(v3, bloom_read32(p));
			p += 4;
			v4 = bloom_xxh32_round(v4, bloom_read32(p));
			p += 4;
		} while (p <= limit);

		h32 = bloom_rotl32(v1, 1) + bloom_rotl32(v2, 7) +
		      bloom_rotl32(v3, 12) + bloom_rotl32(v4, 18);
	} else {
		h32 = seed + BLOOM_XXH_P5;
	}

	h32 += len;

	while (p + 4 <= b_end) {
		h32 += bloom_read32(p) * BLOOM_XXH_P3;
		h32 = bloom_rotl32(h32, 17) * BLOOM_XXH_P4;
		p += 4;
	}

	while (p < b_end) {
		h32 += (*p) * BLOOM_XXH_P5;
		h32 = bloom_rotl32(h32, 11) * BLOOM_XXH_P1;
		p++;
	}

	h32 ^= h32 >> 15;
	h32 *= BLOOM_XXH_P2;
	h32 ^= h32 >> 13;
	h32 *= BLOOM_XXH_P3;
	h32 ^= h32 >> 16;

	return h32;
}

/* Bit index mask for a bitmap of `bytes` bytes (bytes must be a power of 2). */
BLOOM_INLINE __u32 bloom_bit_mask(__u64 bytes)
{
	return (__u32)((bytes << 3) - 1);
}

#endif /* BLOOM_HASH_SCALAR_H */
