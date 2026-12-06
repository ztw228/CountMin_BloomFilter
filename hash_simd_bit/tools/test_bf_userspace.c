// SPDX-License-Identifier: GPL-2.0
// Offline check of ext_hash_simd_bit.h (user space, same source as the kfunc)
//   1. equivalence: SIMD set/test/test_scalar vs a scalar xxh32 reference, bit for bit,
//      k = 1..8, m = 2^5 .. 2^23 bits, random keys
//   2. false-positive rate and average number of probes of the scalar
//      early-exit test for EXACTLY the benchmark workload
//      (m = 2^16, n = 4096 keys, 2M miss keys, k = 2,4,6,8)
//
// Build (needs an AVX2 CPU):
//   gcc -O2 -mavx2 -mbmi -I<eNetSTL>/src/LKMs/eNetSTL -Ioverlay/src/LKMs/eNetSTL
//       tools/test_bf_userspace.c -lm -o /tmp/test_bf
#include <linux/types.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define unlikely(x) __builtin_expect(!!(x), 0)
typedef uint8_t u8;
#define HASH_SIMD_BIT_USERSPACE_TEST
#include "common.h"
#include "xxhash_simd.h"
#include "ext_hash_simd_bit.h"

static const u32 seeds[8] = { 0xec5853, 0xec5859, 0xec5861, 0xec587f,
			      0xec58a7, 0xec58b3, 0xec58c7, 0xec58d1 };
static __m256i seeds_vec;

/* scalar xxh32 for len 13 (copy of src/bpf_kern/xxhash.h, len < 16 path) */
static u32 rotl(u32 x, int r) { return (x << r) | (x >> (32 - r)); }
static u32 xxh32_13(const void *in, u32 seed)
{
	const uint8_t *p = in, *e = p + 13;
	u32 h = seed + 374761393U + 13;

	for (; p + 4 <= e; p += 4) {
		u32 v;
		memcpy(&v, p, 4);
		h += v * 3266489917U;
		h = rotl(h, 17) * 668265263U;
	}
	for (; p < e; p++) {
		h += (*p) * 374761393U;
		h = rotl(h, 11) * 2654435761U;
	}
	h ^= h >> 15;
	h *= 2246822519U;
	h ^= h >> 13;
	h *= 3266489917U;
	h ^= h >> 16;
	return h;
}

static u32 ref_set(const struct pkt_5tuple *k, u32 *bm, u32 shift, u32 K)
{
	u32 nb = 0;
	for (u32 i = 0; i < K; i++) {
		u32 pos = xxh32_13(k, seeds[i]) & ((1U << shift) - 1);
		u32 m = 1U << (pos & 31);
		nb += !(bm[pos >> 5] & m);
		bm[pos >> 5] |= m;
	}
	return nb;
}

static u32 ref_test(const struct pkt_5tuple *k, const u32 *bm, u32 shift,
		    u32 K, u32 *probes)
{
	for (u32 i = 0; i < K; i++) {
		u32 pos = xxh32_13(k, seeds[i]) & ((1U << shift) - 1);
		if (probes)
			(*probes)++;
		if (!(bm[pos >> 5] & (1U << (pos & 31))))
			return 0;
	}
	return 1;
}

static u32 rnd_state = 2463534242U;
static u32 rnd(void)
{
	rnd_state ^= rnd_state << 13;
	rnd_state ^= rnd_state >> 17;
	rnd_state ^= rnd_state << 5;
	return rnd_state;
}

static void rnd_key(struct pkt_5tuple *k)
{
	k->src_ip = rnd();
	k->dst_ip = rnd();
	k->src_port = rnd();
	k->dst_port = rnd();
	k->proto = rnd();
}

/* key exactly as bf_parse() + flow id builds it from bench_xdp's packet */
static void bench_key(struct pkt_5tuple *k, u32 flow)
{
	k->src_ip = flow;
	k->dst_ip = 0x0a000002; /* bpf_ntohl(10.0.0.2) */
	k->src_port = 12345; /* bpf_ntohs() */
	k->dst_port = 80;
	k->proto = 6;
}

int main(void)
{
	static const u32 shifts[] = { 5, 8, 12, 16, 20, 23 };
	long checks = 0, fails = 0;

	xxh_init();
	seeds_vec = _mm256_loadu_si256((const __m256i_u *)seeds);

	/* ---- 1. equivalence ---- */
	for (u32 si = 0; si < sizeof(shifts) / sizeof(shifts[0]); si++) {
		u32 S = shifts[si], words = (1U << S) / 32;
		u32 *a = calloc(words, 4), *b = calloc(words, 4);
		u32 n = (1U << S) / 16 + 1;

		struct pkt_5tuple *keys = calloc(n, sizeof(*keys));

		for (u32 K = 1; K <= 8; K++) {
			memset(a, 0, words * 4);
			memset(b, 0, words * 4);
			rnd_state = 12345 + K * 77 + S;
			for (u32 i = 0; i < n; i++) {
				rnd_key(&keys[i]);
				u32 r = ref_set(&keys[i], a, S, K);
				u32 s = hash_simd_bit_set(&keys[i], &seeds_vec,
							  b, words * 4, K);
				checks++;
				fails += r != s;
			}
			checks++;
			fails += memcmp(a, b, words * 4) != 0;
			/* every inserted key must be found (no false negative) */
			for (u32 i = 0; i < n; i++) {
				checks++;
				fails += hash_simd_bit_test(&keys[i], &seeds_vec,
							    b, words * 4,
							    K) != 1;
				fails += hash_simd_bit_test_scalar(
						 &keys[i], &seeds_vec, b,
						 words * 4, K) != 1;
				checks++;
			}
			for (u32 i = 0; i < 100000; i++) {
				struct pkt_5tuple k;
				rnd_key(&k);
				checks++;
				u32 r = ref_test(&k, a, S, K, NULL);
				fails += r != hash_simd_bit_test(&k, &seeds_vec,
								 b, words * 4, K);
				fails += r != hash_simd_bit_test_scalar(
						      &k, &seeds_vec, b,
						      words * 4, K);
				checks++;
			}
		}
		free(keys);
		free(a);
		free(b);
	}
	/* invalid args */
	{
		u32 bm[8] = { 0 };
		struct pkt_5tuple k = { 0 };
		checks += 5;
		fails += hash_simd_bit_set(&k, &seeds_vec, bm, 32, 0) != ~0U;
		fails += hash_simd_bit_set(&k, &seeds_vec, bm, 32, 9) != ~0U;
		fails += hash_simd_bit_test(&k, &seeds_vec, bm, 6, 4) != ~0U;
		fails += hash_simd_bit_test(&k, &seeds_vec, bm, 2, 4) != ~0U;
		fails += hash_simd_bit_test(&k, &seeds_vec, NULL, 32, 4) != ~0U;
	}
	printf("[1] equivalence: %ld checks, %ld failures -> %s\n\n", checks,
	       fails, fails ? "FAIL" : "PASS");

	/* ---- 2. benchmark workload: FPR + scalar probes ---- */
	printf("[2] benchmark workload (m = 2^16 bits, n = 4096 keys 0..4095, 2,000,000 miss keys)\n\n");
	printf("| k | fill ratio | FPR measured | FPR theory (1-e^{-kn/m})^k | avg probes per miss (eBPF early exit) |\n");
	printf("| :-: | :-: | :-: | :-: | :-: |\n");
	for (u32 K = 2; K <= 8; K += 2) {
		const u32 S = 16, n = 4096, miss = 2000000;
		u32 *bm = calloc((1U << S) / 32, 4), ones = 0, fp = 0, probes = 0;
		for (u32 f = 0; f < n; f++) {
			struct pkt_5tuple k;
			bench_key(&k, f);
			hash_simd_bit_set(&k, &seeds_vec, bm, (1U << S) / 8, K);
		}
		for (u32 w = 0; w < (1U << S) / 32; w++)
			ones += __builtin_popcount(bm[w]);
		for (u32 c = 0; c < miss; c++) {
			struct pkt_5tuple k;
			bench_key(&k, 0x80000000U | c);
			fp += ref_test(&k, bm, S, K, &probes);
		}
		double th = pow(1 - exp(-(double)K * n / (1 << S)), K);
		printf("| %u | %.3f | %.5f | %.5f | %.2f |\n", K,
		       (double)ones / (1 << S), (double)fp / miss, th,
		       (double)probes / miss);
		free(bm);
	}
	return fails != 0;
}
