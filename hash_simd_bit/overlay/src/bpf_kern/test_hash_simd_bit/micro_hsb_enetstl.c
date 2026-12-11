// SPDX-License-Identifier: GPL-2.0
// hash_simd_bit single-API microbenchmark - eNetSTL kfunc.
// Programs: micro_hsb_enetstl_{set,test}_k{1..8}, micro_hsb_enetstl_noop
// One kfunc call per key: bpf_hash_simd_bit_set / bpf_hash_simd_bit_test.

#include "../vmlinux.h"
#include "../common.h"
#include "micro_hsb.h"

char _license[] SEC("license") = "GPL";

PACKET_COUNT_MAP_DEFINE

extern __u32 bpf_hash_simd_bit_set(const struct pkt_5tuple *buf, void *bitmap,
				   __u32 bitmap__sz, __u32 hash_num) __ksym;
extern __u32 bpf_hash_simd_bit_test(const struct pkt_5tuple *buf,
				    const void *bitmap, __u32 bitmap__sz,
				    __u32 hash_num) __ksym;

static __always_inline __u32 en_set(struct mh_bitmap *bm, struct pkt_5tuple *key,
				    const __u32 K)
{
	return bpf_hash_simd_bit_set(key, bm->w, MH_BYTES, K);
}

static __always_inline __u32 en_test(struct mh_bitmap *bm, struct pkt_5tuple *key,
				     const __u32 K)
{
	return bpf_hash_simd_bit_test(key, bm->w, MH_BYTES, K);
}

MH_DEFINE_ALL(micro_hsb_enetstl, en_set, en_test)
MH_DEFINE_NOOP(micro_hsb_enetstl)
