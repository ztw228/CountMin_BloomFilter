// SPDX-License-Identifier: GPL-2.0
// Level-3 Microbenchmark (eNetSTL AVX2 kfunc) for hash_simd_bit (EuroSys '25 §6.4).
// Measures pure bpf_hash_simd_bit_{set,test} time WITHOUT packet parsing.
//
// Contains 8 XDP entry points selectable via bench_xdp's 5th argument:
//   Set bits (Insert):     xdp_set_2, xdp_set_4, xdp_set_6, xdp_set_8
//   Test bits (LookupHit): xdp_test_hit_2, xdp_test_hit_4, xdp_test_hit_6, xdp_test_hit_8

#include "../vmlinux.h"
#include "../common.h"

char _license[] SEC("license") = "GPL";

PACKET_COUNT_MAP_DEFINE

#define BF_BYTES 8192
#define BF_U64_WORDS (BF_BYTES / sizeof(__u64))

extern void bpf_hash_simd_bit_set(const struct pkt_5tuple *buf, void *mem,
				  u64 size__sz, u32 hash_num) __ksym;
extern int bpf_hash_simd_bit_test(const struct pkt_5tuple *buf, const void *mem,
				  u64 size__sz, u32 hash_num) __ksym;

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

#define DEFINE_ENETSTL_MICRO_SET(K)                                          \
	SEC("xdp") int xdp_set_##K(struct xdp_md *ctx)                       \
	{                                                                    \
		LATENCY_START_TIMESTAMP_DEFINE                               \
		__u32 zero = 0;                                              \
		struct micro_bf_state *st =                                  \
			bpf_map_lookup_elem(&micro_state_map, &zero);        \
		if (!st)                                                     \
			return XDP_DROP;                                     \
		if (unlikely(!st->init)) {                                   \
			init_state_pkt(st);                                  \
			st->init = 1;                                        \
		}                                                            \
		struct pkt_5tuple pkt = st->pkt;                             \
		bpf_hash_simd_bit_set(&pkt, st->words, sizeof(st->words), K);\
		PACKET_COUNT_MAP_UPDATE                                      \
		return XDP_DROP;                                             \
	}

#define DEFINE_ENETSTL_MICRO_TEST_HIT(K)                                        \
	SEC("xdp") int xdp_test_hit_##K(struct xdp_md *ctx)                     \
	{                                                                       \
		LATENCY_START_TIMESTAMP_DEFINE                                  \
		__u32 zero = 0;                                                 \
		struct micro_bf_state *st =                                     \
			bpf_map_lookup_elem(&micro_state_map, &zero);           \
		if (!st)                                                        \
			return XDP_DROP;                                        \
		if (unlikely(!st->init)) {                                      \
			init_state_pkt(st);                                     \
			struct pkt_5tuple init_pkt = st->pkt;                   \
			bpf_hash_simd_bit_set(&init_pkt, st->words,             \
					      sizeof(st->words), K);            \
			st->init = 1;                                           \
		}                                                               \
		struct pkt_5tuple pkt = st->pkt;                                \
		int hit = bpf_hash_simd_bit_test(&pkt, st->words,               \
						 sizeof(st->words), K);         \
		WRITE_ONCE(st->sink, st->sink + (unsigned int)hit);             \
		PACKET_COUNT_MAP_UPDATE                                         \
		return XDP_DROP;                                                \
	}

DEFINE_ENETSTL_MICRO_SET(2)
DEFINE_ENETSTL_MICRO_SET(4)
DEFINE_ENETSTL_MICRO_SET(6)
DEFINE_ENETSTL_MICRO_SET(8)

DEFINE_ENETSTL_MICRO_TEST_HIT(2)
DEFINE_ENETSTL_MICRO_TEST_HIT(4)
DEFINE_ENETSTL_MICRO_TEST_HIT(6)
DEFINE_ENETSTL_MICRO_TEST_HIT(8)
