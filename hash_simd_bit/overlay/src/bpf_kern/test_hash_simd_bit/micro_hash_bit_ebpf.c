// SPDX-License-Identifier: GPL-2.0
// Level-3 Microbenchmark (Pure eBPF baseline) for hash_simd_bit (EuroSys '25 §6.4).
// Measures pure multi-hash + bitset operation time WITHOUT packet parsing.
//
// Contains 8 XDP entry points selectable via bench_xdp's 5th argument:
//   Set bits (Insert):     xdp_set_2, xdp_set_4, xdp_set_6, xdp_set_8
//   Test bits (LookupHit): xdp_test_hit_2, xdp_test_hit_4, xdp_test_hit_6, xdp_test_hit_8
// Plus xdp_baseline_noop to measure map-lookup + test_run fixed overhead.

#include "../vmlinux.h"
#include "../common.h"
#include "../xxhash.h"

char _license[] SEC("license") = "GPL";

PACKET_COUNT_MAP_DEFINE

#define BF_BYTES 8192
#define BF_U64_WORDS (BF_BYTES / sizeof(__u64))
#define BF_BITS (BF_BYTES * 8)

static const __u32 bf_seeds[8] = {
	0xec5853, 0xec5859, 0xec5861, 0xec587f,
	0xec58a7, 0xec58b3, 0xec58c7, 0xec58d1,
};

struct micro_bf_state {
	__u32 init;
	__u32 sink;
	struct pkt_5tuple pkt;
	__u8 pad[3];
	__u64 words[BF_U64_WORDS];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct micro_bf_state);
	__uint(max_entries, 1);
} micro_state_map SEC(".maps");

static __always_inline void init_state_pkt(struct micro_bf_state *st)
{
	st->pkt.src_ip = 0x0a000001;
	st->pkt.dst_ip = 0x0a000002;
	st->pkt.src_port = 12345;
	st->pkt.dst_port = 80;
	st->pkt.proto = IPPROTO_TCP;
}

static __always_inline void sw_bit_set(struct micro_bf_state *st, int hash_num)
{
	/* Read pkt through map pointer so clang -O2 cannot constant-fold xxh32 */
	struct pkt_5tuple pkt = st->pkt;
#pragma clang loop unroll(full)
	for (int i = 0; i < hash_num; i++) {
		__u32 h = xxh32(&pkt, sizeof(pkt), bf_seeds[i]);
		__u32 bit_idx = h & (BF_BITS - 1);
		__u32 word_idx = (bit_idx >> 6) & (BF_U64_WORDS - 1);
		__u64 mask = 1ULL << (bit_idx & 63);
		__u64 word = READ_ONCE(st->words[word_idx]);
		if ((word & mask) == 0)
			WRITE_ONCE(st->words[word_idx], word | mask);
	}
}

static __always_inline int sw_bit_test(struct micro_bf_state *st, int hash_num)
{
	struct pkt_5tuple pkt = st->pkt;
#pragma clang loop unroll(full)
	for (int i = 0; i < hash_num; i++) {
		__u32 h = xxh32(&pkt, sizeof(pkt), bf_seeds[i]);
		__u32 bit_idx = h & (BF_BITS - 1);
		__u32 word_idx = (bit_idx >> 6) & (BF_U64_WORDS - 1);
		__u64 mask = 1ULL << (bit_idx & 63);
		if ((READ_ONCE(st->words[word_idx]) & mask) == 0)
			return 0;
	}
	return 1;
}

#define DEFINE_EBPF_MICRO_SET(K)                                      \
	SEC("xdp") int xdp_set_##K(struct xdp_md *ctx)                \
	{                                                             \
		LATENCY_START_TIMESTAMP_DEFINE                        \
		__u32 zero = 0;                                       \
		struct micro_bf_state *st =                           \
			bpf_map_lookup_elem(&micro_state_map, &zero); \
		if (!st)                                              \
			return XDP_DROP;                              \
		if (unlikely(!st->init)) {                            \
			init_state_pkt(st);                           \
			st->init = 1;                                 \
		}                                                     \
		sw_bit_set(st, K);                                    \
		PACKET_COUNT_MAP_UPDATE                               \
		return XDP_DROP;                                      \
	}

#define DEFINE_EBPF_MICRO_TEST_HIT(K)                                 \
	SEC("xdp") int xdp_test_hit_##K(struct xdp_md *ctx)           \
	{                                                             \
		LATENCY_START_TIMESTAMP_DEFINE                        \
		__u32 zero = 0;                                       \
		struct micro_bf_state *st =                           \
			bpf_map_lookup_elem(&micro_state_map, &zero); \
		if (!st)                                              \
			return XDP_DROP;                              \
		if (unlikely(!st->init)) {                            \
			init_state_pkt(st);                           \
			sw_bit_set(st, K);                            \
			st->init = 1;                                 \
		}                                                     \
		int hit = sw_bit_test(st, K);                         \
		WRITE_ONCE(st->sink, st->sink + (unsigned int)hit);   \
		PACKET_COUNT_MAP_UPDATE                               \
		return XDP_DROP;                                      \
	}

DEFINE_EBPF_MICRO_SET(2)
DEFINE_EBPF_MICRO_SET(4)
DEFINE_EBPF_MICRO_SET(6)
DEFINE_EBPF_MICRO_SET(8)

DEFINE_EBPF_MICRO_TEST_HIT(2)
DEFINE_EBPF_MICRO_TEST_HIT(4)
DEFINE_EBPF_MICRO_TEST_HIT(6)
DEFINE_EBPF_MICRO_TEST_HIT(8)

SEC("xdp")
int xdp_baseline_noop(struct xdp_md *ctx)
{
	LATENCY_START_TIMESTAMP_DEFINE
	__u32 zero = 0;
	struct micro_bf_state *st = bpf_map_lookup_elem(&micro_state_map, &zero);
	if (!st)
		return XDP_DROP;
	WRITE_ONCE(st->sink, st->sink + 1);
	PACKET_COUNT_MAP_UPDATE
	return XDP_DROP;
}
