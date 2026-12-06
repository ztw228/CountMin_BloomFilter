// SPDX-License-Identifier: GPL-2.0
// Bloom Filter NF - pure eBPF mode.
// k scalar xxh32 hashes (same seeds as exp5 Count-min), scalar bit set,
// scalar bit test WITH early exit (stop at the first clear bit).
// Programs: ebpf_bf_{ins,hit,miss}_k{2,4,6,8}_s16 and the m-sweep
//           ebpf_bf_{ins,hit,miss}_k8_s{12,14,18,20,23}

#include "../vmlinux.h"
#include "../common.h"
#include "../xxhash.h"
#include "bf_config.h"

char _license[] SEC("license") = "GPL";

PACKET_COUNT_MAP_DEFINE
BF_MAPS_DEFINE

static __always_inline __u32 ebpf_bf_set(struct bf_bitmap *bm,
					 struct bf_key *key, const __u32 K,
					 const __u32 S)
{
	__u32 newbits = 0;

#pragma clang loop unroll(full)
	for (__u32 i = 0; i < K; i++) {
		__u32 pos = xxh32(&key->pkt, sizeof(key->pkt), bf_seeds[i]) &
			    ((1U << S) - 1);
		__u32 w = (pos >> 5) & (BF_MAX_WORDS - 1);
		__u32 m = 1U << (pos & 31);
		__u32 old = bm->w[w];

		newbits += (old & m) == 0;
		bm->w[w] = old | m;
	}
	return newbits;
}

static __always_inline __u32 ebpf_bf_test(struct bf_bitmap *bm,
					  struct bf_key *key, const __u32 K,
					  const __u32 S)
{
#pragma clang loop unroll(full)
	for (__u32 i = 0; i < K; i++) {
		__u32 pos = xxh32(&key->pkt, sizeof(key->pkt), bf_seeds[i]) &
			    ((1U << S) - 1);
		__u32 w = (pos >> 5) & (BF_MAX_WORDS - 1);

		if (!(bm->w[w] & (1U << (pos & 31))))
			return 0; /* early exit */
	}
	return 1;
}

BF_DEFINE_K_GRID(ebpf_bf, ebpf_bf_set, ebpf_bf_test)
BF_DEFINE_M_GRID(ebpf_bf, ebpf_bf_set, ebpf_bf_test)
