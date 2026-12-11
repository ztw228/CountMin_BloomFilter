// SPDX-License-Identifier: GPL-2.0
// hash_simd_bit single-API microbenchmark - pure eBPF baseline.
// Programs: micro_hsb_ebpf_{set,test}_k{1..8}, micro_hsb_ebpf_noop
// K scalar xxh32 (same seeds as the kfunc) + scalar bit set / test.

#include "../vmlinux.h"
#include "../common.h"
#include "../xxhash.h"
#include "micro_hsb.h"

char _license[] SEC("license") = "GPL";

PACKET_COUNT_MAP_DEFINE

static __always_inline __u32 eb_set(struct mh_bitmap *bm, struct pkt_5tuple *key,
				    const __u32 K)
{
	__u32 newbits = 0;

#pragma clang loop unroll(full)
	for (__u32 i = 0; i < K; i++) {
		__u32 pos = xxh32(key, sizeof(*key), bf_seeds[i]) & ((1U << MH_SHIFT) - 1);
		__u32 w = (pos >> 5) & (MH_WORDS - 1);
		__u32 m = 1U << (pos & 31);
		__u32 old = bm->w[w];

		newbits += (old & m) == 0;
		bm->w[w] = old | m;
	}
	return newbits;
}

static __always_inline __u32 eb_test(struct mh_bitmap *bm, struct pkt_5tuple *key,
				     const __u32 K)
{
#pragma clang loop unroll(full)
	for (__u32 i = 0; i < K; i++) {
		__u32 pos = xxh32(key, sizeof(*key), bf_seeds[i]) & ((1U << MH_SHIFT) - 1);
		__u32 w = (pos >> 5) & (MH_WORDS - 1);

		if (!(bm->w[w] & (1U << (pos & 31))))
			return 0;
	}
	return 1;
}

MH_DEFINE_ALL(micro_hsb_ebpf, eb_set, eb_test)
MH_DEFINE_NOOP(micro_hsb_ebpf)
