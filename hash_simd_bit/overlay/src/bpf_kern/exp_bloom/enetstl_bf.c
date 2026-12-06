// SPDX-License-Identifier: GPL-2.0
// Bloom Filter NF - eNetSTL mode.
//   enetstl_bf_*  : one kfunc per key: bpf_hash_simd_bit_set / _test
//                   (8 AVX2 hashes + vector bit positions + gather test)
//   enetstls_bf_* : ablation "scalar test": same set, but the test kfunc
//                   bpf_hash_simd_bit_test_scalar reads the k words with
//                   scalar loads + early exit instead of an AVX2 gather.
//   enetstlh_bf_* : ablation "hash-only": bpf_hash_simd_u32x8 gives the 8
//                   SIMD hashes, the bit work (with early exit) stays in BPF.
// Same bitmap, seeds and workload as ebpf_bf.c.

#include "../vmlinux.h"
#include "../common.h"
#include "bf_config.h"

char _license[] SEC("license") = "GPL";

PACKET_COUNT_MAP_DEFINE
BF_MAPS_DEFINE

extern __u32 bpf_hash_simd_bit_set(const struct pkt_5tuple *buf, void *bitmap,
				   __u32 bitmap__sz, __u32 hash_num) __ksym;
extern __u32 bpf_hash_simd_bit_test(const struct pkt_5tuple *buf,
				    const void *bitmap, __u32 bitmap__sz,
				    __u32 hash_num) __ksym;
extern __u32 bpf_hash_simd_bit_test_scalar(const struct pkt_5tuple *buf,
					   const void *bitmap,
					   __u32 bitmap__sz,
					   __u32 hash_num) __ksym;
extern int bpf_hash_simd_u32x8(const struct pkt_5tuple *buf, void *out,
			       __u32 out__sz) __ksym;

/* ---- fused kfunc ---- */
static __always_inline __u32 enetstl_bf_set(struct bf_bitmap *bm,
					    struct bf_key *key, const __u32 K,
					    const __u32 S)
{
	return bpf_hash_simd_bit_set(&key->pkt, bm->w, BF_BYTES(S), K);
}

static __always_inline __u32 enetstl_bf_test(struct bf_bitmap *bm,
					     struct bf_key *key, const __u32 K,
					     const __u32 S)
{
	return bpf_hash_simd_bit_test(&key->pkt, bm->w, BF_BYTES(S), K);
}

/* ---- ablation: fused kfunc, but test without gather (scalar + early exit) */
static __always_inline __u32 enetstls_bf_test(struct bf_bitmap *bm,
					      struct bf_key *key,
					      const __u32 K, const __u32 S)
{
	return bpf_hash_simd_bit_test_scalar(&key->pkt, bm->w, BF_BYTES(S), K);
}

/* ---- ablation: SIMD hashes only ---- */
static __always_inline __u32 enetstlh_bf_set(struct bf_bitmap *bm,
					     struct bf_key *key, const __u32 K,
					     const __u32 S)
{
	__u32 h[8] = {}, newbits = 0;

	bpf_hash_simd_u32x8(&key->pkt, h, sizeof(h));
#pragma clang loop unroll(full)
	for (__u32 i = 0; i < K; i++) {
		__u32 pos = h[i] & ((1U << S) - 1);
		__u32 w = (pos >> 5) & (BF_MAX_WORDS - 1);
		__u32 m = 1U << (pos & 31);
		__u32 old = bm->w[w];

		newbits += (old & m) == 0;
		bm->w[w] = old | m;
	}
	return newbits;
}

static __always_inline __u32 enetstlh_bf_test(struct bf_bitmap *bm,
					      struct bf_key *key,
					      const __u32 K, const __u32 S)
{
	__u32 h[8] = {};

	bpf_hash_simd_u32x8(&key->pkt, h, sizeof(h));
#pragma clang loop unroll(full)
	for (__u32 i = 0; i < K; i++) {
		__u32 pos = h[i] & ((1U << S) - 1);
		__u32 w = (pos >> 5) & (BF_MAX_WORDS - 1);

		if (!(bm->w[w] & (1U << (pos & 31))))
			return 0;
	}
	return 1;
}

BF_DEFINE_K_GRID(enetstl_bf, enetstl_bf_set, enetstl_bf_test)
BF_DEFINE_M_GRID(enetstl_bf, enetstl_bf_set, enetstl_bf_test)
BF_DEFINE_K_GRID(enetstlh_bf, enetstlh_bf_set, enetstlh_bf_test)
BF_DEFINE_K_GRID(enetstls_bf, enetstl_bf_set, enetstls_bf_test)
