// SPDX-License-Identifier: GPL-2.0
// Bloom Filter NF - reference: the kernel's built-in BPF_MAP_TYPE_BLOOM_FILTER
// (kernel/bpf/bloom_filter.c, since Linux 5.16), called through the
// bpf_map_push_elem / bpf_map_peek_elem helpers.
// Differences to our three modes (reported in the README):
//   - hash = jhash2 over the 16-byte key with a random seed (+i per hash),
//     not xxh32, so the false positives are different keys;
//   - bits are set with atomic set_bit (map is shared, not per-CPU);
//   - m is derived by the kernel: roundup_pow_of_two(max_entries * k / 5 * 7);
//     max_entries below is chosen so that m = 2^16 for every k.

#include "../vmlinux.h"
#include "../common.h"
#include "bf_config.h"

char _license[] SEC("license") = "GPL";

PACKET_COUNT_MAP_DEFINE
BF_MAPS_DEFINE

#define BUILTIN_BLOOM_MAP(K, N)                          \
	struct {                                         \
		__uint(type, BPF_MAP_TYPE_BLOOM_FILTER); \
		__type(value, struct bf_key);            \
		__uint(max_entries, N);                  \
		__uint(map_extra, K);                    \
	} bloom_k##K SEC(".maps");

/* floor(65536 * 5 / (7 * K)) -> kernel rounds up to exactly 65536 bits */
BUILTIN_BLOOM_MAP(2, 23405)
BUILTIN_BLOOM_MAP(4, 11702)
BUILTIN_BLOOM_MAP(6, 7801)
BUILTIN_BLOOM_MAP(8, 5851)

#define BUILTIN_OPS(K)                                                        \
	static __always_inline __u32 builtin_bf_set_##K(                      \
		struct bf_bitmap *bm, struct bf_key *key, const __u32 k,      \
		const __u32 S)                                                \
	{                                                                     \
		return bpf_map_push_elem(&bloom_k##K, key, BPF_ANY) == 0;     \
	}                                                                     \
	static __always_inline __u32 builtin_bf_test_##K(                     \
		struct bf_bitmap *bm, struct bf_key *key, const __u32 k,      \
		const __u32 S)                                                \
	{                                                                     \
		return bpf_map_peek_elem(&bloom_k##K, key) == 0;              \
	}

BUILTIN_OPS(2)
BUILTIN_OPS(4)
BUILTIN_OPS(6)
BUILTIN_OPS(8)

BF_DEFINE_PROGS(builtin_bf, builtin_bf_set_2, builtin_bf_test_2, 2, 16)
BF_DEFINE_PROGS(builtin_bf, builtin_bf_set_4, builtin_bf_test_4, 4, 16)
BF_DEFINE_PROGS(builtin_bf, builtin_bf_set_6, builtin_bf_test_6, 6, 16)
BF_DEFINE_PROGS(builtin_bf, builtin_bf_set_8, builtin_bf_test_8, 8, 16)
