// SPDX-License-Identifier: GPL-2.0
// Pure eBPF Bloom Filter NF (k = 2, 4, 6, 8; Insert & Lookup Hit).
// Matches exp5 convention: k <= 2 uses software crc32c, k >= 4 uses software xxh32.

#include "../vmlinux.h"
#include "../common.h"
#include "../xxhash.h"
#include "../crc.h"
#include "bf_config.h"

char _license[] SEC("license") = "GPL";

PACKET_COUNT_MAP_DEFINE

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct bf_state);
	__uint(max_entries, 1);
} bf_map SEC(".maps");

static __always_inline void ebpf_bf_set_crc(struct bf_state *st,
					    const struct pkt_5tuple *pkt,
					    int hash_num)
{
#pragma clang loop unroll(full)
	for (int i = 0; i < hash_num; i++) {
		__u32 h = crc32c(pkt, sizeof(*pkt), bf_seeds[i]);
		__u32 bit_idx = h & (BF_BITS - 1);
		__u32 word_idx = (bit_idx >> 6) & (BF_U64_WORDS - 1);
		__u64 mask = 1ULL << (bit_idx & 63);
		__u64 word = READ_ONCE(st->words[word_idx]);
		if ((word & mask) == 0)
			WRITE_ONCE(st->words[word_idx], word | mask);
	}
}

static __always_inline int ebpf_bf_test_crc(const struct bf_state *st,
					    const struct pkt_5tuple *pkt,
					    int hash_num)
{
#pragma clang loop unroll(full)
	for (int i = 0; i < hash_num; i++) {
		__u32 h = crc32c(pkt, sizeof(*pkt), bf_seeds[i]);
		__u32 bit_idx = h & (BF_BITS - 1);
		__u32 word_idx = (bit_idx >> 6) & (BF_U64_WORDS - 1);
		__u64 mask = 1ULL << (bit_idx & 63);
		if ((READ_ONCE(st->words[word_idx]) & mask) == 0)
			return 0;
	}
	return 1;
}

static __always_inline void ebpf_bf_set_xxh(struct bf_state *st,
					    const struct pkt_5tuple *pkt,
					    int hash_num)
{
#pragma clang loop unroll(full)
	for (int i = 0; i < hash_num; i++) {
		__u32 h = xxh32(pkt, sizeof(*pkt), bf_seeds[i]);
		__u32 bit_idx = h & (BF_BITS - 1);
		__u32 word_idx = (bit_idx >> 6) & (BF_U64_WORDS - 1);
		__u64 mask = 1ULL << (bit_idx & 63);
		__u64 word = READ_ONCE(st->words[word_idx]);
		if ((word & mask) == 0)
			WRITE_ONCE(st->words[word_idx], word | mask);
	}
}

static __always_inline int ebpf_bf_test_xxh(const struct bf_state *st,
					    const struct pkt_5tuple *pkt,
					    int hash_num)
{
#pragma clang loop unroll(full)
	for (int i = 0; i < hash_num; i++) {
		__u32 h = xxh32(pkt, sizeof(*pkt), bf_seeds[i]);
		__u32 bit_idx = h & (BF_BITS - 1);
		__u32 word_idx = (bit_idx >> 6) & (BF_U64_WORDS - 1);
		__u64 mask = 1ULL << (bit_idx & 63);
		if ((READ_ONCE(st->words[word_idx]) & mask) == 0)
			return 0;
	}
	return 1;
}

#define DEFINE_EBPF_BF_SET(K, FN)                                       \
	SEC("xdp") int xdp_set_##K(struct xdp_md *ctx)                  \
	{                                                               \
		LATENCY_START_TIMESTAMP_DEFINE                          \
		void *data_end = (void *)(long)ctx->data_end;           \
		void *data = (void *)(long)ctx->data;                   \
		struct hdr_cursor nh = { .pos = data };                 \
		struct pkt_5tuple pkt;                                  \
		__u32 zero = 0;                                         \
		if (parse_pkt_5tuple(&nh, data_end, &pkt) != 0)         \
			return XDP_DROP;                                \
		struct bf_state *st = bpf_map_lookup_elem(&bf_map, &zero); \
		if (!st)                                                \
			return XDP_DROP;                                \
		FN(st, &pkt, K);                                        \
		PACKET_COUNT_MAP_UPDATE                                 \
		return XDP_DROP;                                        \
	}

#define DEFINE_EBPF_BF_TEST_HIT(K, SET_FN, TEST_FN)                     \
	SEC("xdp") int xdp_test_hit_##K(struct xdp_md *ctx)             \
	{                                                               \
		LATENCY_START_TIMESTAMP_DEFINE                          \
		void *data_end = (void *)(long)ctx->data_end;           \
		void *data = (void *)(long)ctx->data;                   \
		struct hdr_cursor nh = { .pos = data };                 \
		struct pkt_5tuple pkt;                                  \
		__u32 zero = 0;                                         \
		if (parse_pkt_5tuple(&nh, data_end, &pkt) != 0)         \
			return XDP_DROP;                                \
		struct bf_state *st = bpf_map_lookup_elem(&bf_map, &zero); \
		if (!st)                                                \
			return XDP_DROP;                                \
		if (unlikely(!st->init)) {                              \
			SET_FN(st, &pkt, K);                            \
			st->init = 1;                                   \
		}                                                       \
		int hit = TEST_FN(st, &pkt, K);                         \
		if (unlikely(hit != 1))                                 \
			return XDP_ABORTED;                             \
		WRITE_ONCE(st->sink, st->sink + (unsigned int)hit);     \
		PACKET_COUNT_MAP_UPDATE                                 \
		return XDP_DROP;                                        \
	}

DEFINE_EBPF_BF_SET(2, ebpf_bf_set_crc)
DEFINE_EBPF_BF_SET(4, ebpf_bf_set_xxh)
DEFINE_EBPF_BF_SET(6, ebpf_bf_set_xxh)
DEFINE_EBPF_BF_SET(8, ebpf_bf_set_xxh)

DEFINE_EBPF_BF_TEST_HIT(2, ebpf_bf_set_crc, ebpf_bf_test_crc)
DEFINE_EBPF_BF_TEST_HIT(4, ebpf_bf_set_xxh, ebpf_bf_test_xxh)
DEFINE_EBPF_BF_TEST_HIT(6, ebpf_bf_set_xxh, ebpf_bf_test_xxh)
DEFINE_EBPF_BF_TEST_HIT(8, ebpf_bf_set_xxh, ebpf_bf_test_xxh)
