// SPDX-License-Identifier: GPL-2.0
// eNetSTL Bloom Filter NF (k = 2, 4, 6, 8; Insert & Lookup Hit).
// Follows EuroSys '25 Listing 4 & exp5:
//   - k <= 2: hardware SSE4.2 bpf_crc32c_sse
//   - k >= 4: AVX2 unified post-hashing bpf_hash_simd_bit_{set,test}

#include "../vmlinux.h"
#include "../common.h"
#include "bf_config.h"

char _license[] SEC("license") = "GPL";

PACKET_COUNT_MAP_DEFINE

extern uint32_t bpf_crc32c_sse(const void *data, uint32_t data__sz,
			       uint32_t init_val) __ksym;
extern void bpf_hash_simd_bit_set(const struct pkt_5tuple *buf, void *mem,
				  u64 size__sz, u32 hash_num) __ksym;
extern int bpf_hash_simd_bit_test(const struct pkt_5tuple *buf, const void *mem,
				  u64 size__sz, u32 hash_num) __ksym;

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct bf_state);
	__uint(max_entries, 1);
} bf_map SEC(".maps");

static __always_inline void enetstl_bf_set_crc2(struct bf_state *st,
						const struct pkt_5tuple *pkt)
{
#pragma clang loop unroll(full)
	for (int i = 0; i < 2; i++) {
		__u32 h = bpf_crc32c_sse(pkt, sizeof(*pkt), bf_seeds[i]);
		__u32 bit_idx = h & (BF_BITS - 1);
		__u32 word_idx = (bit_idx >> 6) & (BF_U64_WORDS - 1);
		__u64 mask = 1ULL << (bit_idx & 63);
		__u64 word = READ_ONCE(st->words[word_idx]);
		if ((word & mask) == 0)
			WRITE_ONCE(st->words[word_idx], word | mask);
	}
}

static __always_inline int enetstl_bf_test_crc2(const struct bf_state *st,
						const struct pkt_5tuple *pkt)
{
#pragma clang loop unroll(full)
	for (int i = 0; i < 2; i++) {
		__u32 h = bpf_crc32c_sse(pkt, sizeof(*pkt), bf_seeds[i]);
		__u32 bit_idx = h & (BF_BITS - 1);
		__u32 word_idx = (bit_idx >> 6) & (BF_U64_WORDS - 1);
		__u64 mask = 1ULL << (bit_idx & 63);
		if ((READ_ONCE(st->words[word_idx]) & mask) == 0)
			return 0;
	}
	return 1;
}

SEC("xdp")
int xdp_set_2(struct xdp_md *ctx)
{
	LATENCY_START_TIMESTAMP_DEFINE
	void *data_end = (void *)(long)ctx->data_end;
	void *data = (void *)(long)ctx->data;
	struct hdr_cursor nh = { .pos = data };
	struct pkt_5tuple pkt;
	__u32 zero = 0;

	if (parse_pkt_5tuple(&nh, data_end, &pkt) != 0)
		return XDP_DROP;
	struct bf_state *st = bpf_map_lookup_elem(&bf_map, &zero);
	if (!st)
		return XDP_DROP;

	enetstl_bf_set_crc2(st, &pkt);
	PACKET_COUNT_MAP_UPDATE
	return XDP_DROP;
}

SEC("xdp")
int xdp_test_hit_2(struct xdp_md *ctx)
{
	LATENCY_START_TIMESTAMP_DEFINE
	void *data_end = (void *)(long)ctx->data_end;
	void *data = (void *)(long)ctx->data;
	struct hdr_cursor nh = { .pos = data };
	struct pkt_5tuple pkt;
	__u32 zero = 0;

	if (parse_pkt_5tuple(&nh, data_end, &pkt) != 0)
		return XDP_DROP;
	struct bf_state *st = bpf_map_lookup_elem(&bf_map, &zero);
	if (!st)
		return XDP_DROP;

	if (unlikely(!st->init)) {
		enetstl_bf_set_crc2(st, &pkt);
		st->init = 1;
	}
	int hit = enetstl_bf_test_crc2(st, &pkt);
	if (unlikely(hit != 1))
		return XDP_ABORTED;
	WRITE_ONCE(st->sink, st->sink + (unsigned int)hit);
	PACKET_COUNT_MAP_UPDATE
	return XDP_DROP;
}

#define DEFINE_ENETSTL_BF_SET_SIMD(K)                                      \
	SEC("xdp") int xdp_set_##K(struct xdp_md *ctx)                     \
	{                                                                  \
		LATENCY_START_TIMESTAMP_DEFINE                             \
		void *data_end = (void *)(long)ctx->data_end;              \
		void *data = (void *)(long)ctx->data;                      \
		struct hdr_cursor nh = { .pos = data };                    \
		struct pkt_5tuple pkt;                                     \
		__u32 zero = 0;                                            \
		if (parse_pkt_5tuple(&nh, data_end, &pkt) != 0)            \
			return XDP_DROP;                                   \
		struct bf_state *st = bpf_map_lookup_elem(&bf_map, &zero); \
		if (!st)                                                   \
			return XDP_DROP;                                   \
		bpf_hash_simd_bit_set(&pkt, st->words, sizeof(st->words), K); \
		PACKET_COUNT_MAP_UPDATE                                    \
		return XDP_DROP;                                           \
	}

#define DEFINE_ENETSTL_BF_TEST_HIT_SIMD(K)                                 \
	SEC("xdp") int xdp_test_hit_##K(struct xdp_md *ctx)                \
	{                                                                  \
		LATENCY_START_TIMESTAMP_DEFINE                             \
		void *data_end = (void *)(long)ctx->data_end;              \
		void *data = (void *)(long)ctx->data;                      \
		struct hdr_cursor nh = { .pos = data };                    \
		struct pkt_5tuple pkt;                                     \
		__u32 zero = 0;                                            \
		if (parse_pkt_5tuple(&nh, data_end, &pkt) != 0)            \
			return XDP_DROP;                                   \
		struct bf_state *st = bpf_map_lookup_elem(&bf_map, &zero); \
		if (!st)                                                   \
			return XDP_DROP;                                   \
		if (unlikely(!st->init)) {                                 \
			bpf_hash_simd_bit_set(&pkt, st->words,             \
					      sizeof(st->words), K);       \
			st->init = 1;                                      \
		}                                                          \
		int hit = bpf_hash_simd_bit_test(&pkt, st->words,          \
						 sizeof(st->words), K);    \
		if (unlikely(hit != 1))                                    \
			return XDP_ABORTED;                                \
		WRITE_ONCE(st->sink, st->sink + (unsigned int)hit);        \
		PACKET_COUNT_MAP_UPDATE                                    \
		return XDP_DROP;                                           \
	}

DEFINE_ENETSTL_BF_SET_SIMD(4)
DEFINE_ENETSTL_BF_SET_SIMD(6)
DEFINE_ENETSTL_BF_SET_SIMD(8)

DEFINE_ENETSTL_BF_TEST_HIT_SIMD(4)
DEFINE_ENETSTL_BF_TEST_HIT_SIMD(6)
DEFINE_ENETSTL_BF_TEST_HIT_SIMD(8)
