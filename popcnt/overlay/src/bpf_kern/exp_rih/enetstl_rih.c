// SPDX-License-Identifier: GPL-2.0
// eNetSTL Wide-Bitmap Rank-Indexed Hashing (RIH) Flow-Table Lookup NF.
// Uses bpf_popcnt_mem() for prefix words and bpf_popcnt_u64() for tail word.
// Bucket bitmap widths: 64, 256, 512, 1024 bytes (512, 2048, 4096, 8192 bits).

#include "../vmlinux.h"
#include "../common.h"
#include "../xxhash.h"
#include "rih_config.h"

char _license[] SEC("license") = "GPL";

PACKET_COUNT_MAP_DEFINE

extern __u32 bpf_popcnt_u64(__u64 val) __ksym;
extern int bpf_popcnt_mem(const void *mem, __u64 size__sz) __ksym;

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct rih_bucket);
	__uint(max_entries, 1);
} rih_map SEC(".maps");

static __noinline void rih_init_bucket(struct rih_bucket *bkt, __u32 n_words,
				       __u32 word_idx, __u32 bit_off, __u32 fp)
{
	__u32 rank = 0;

	for (__u32 i = 0; i < RIH_MAX_BITMAP_WORDS; i++) {
		if (i >= n_words)
			break;
		WRITE_ONCE(bkt->bitmap[i], RIH_OCCUPANCY_PATTERN);
	}

	if (word_idx < RIH_MAX_BITMAP_WORDS) {
		__u64 w = bkt->bitmap[word_idx] | (1ULL << (bit_off & 63U));
		WRITE_ONCE(bkt->bitmap[word_idx], w);
	}

	for (__u32 i = 0; i < RIH_MAX_BITMAP_WORDS; i++) {
		if (i >= word_idx)
			break;
		rank += rih_swar_popcnt64(READ_ONCE(bkt->bitmap[i]));
	}
	if (word_idx < RIH_MAX_BITMAP_WORDS) {
		__u64 mask = (1ULL << (bit_off & 63U)) - 1ULL;
		rank += rih_swar_popcnt64(READ_ONCE(bkt->bitmap[word_idx]) & mask);
	}

	if (rank < RIH_MAX_ENTRIES) {
		bkt->entries[rank].fp = fp;
		bkt->entries[rank].pkt_cnt = 0;
	}
	bkt->init = 1;
}

#define DEFINE_ENETSTL_RIH(BYTES, BITS_SHIFT)                                     \
	SEC("xdp") int xdp_rih_##BYTES(struct xdp_md *ctx)                        \
	{                                                                         \
		LATENCY_START_TIMESTAMP_DEFINE                                    \
		void *data_end = (void *)(long)ctx->data_end;                     \
		void *data = (void *)(long)ctx->data;                             \
		struct hdr_cursor nh = { .pos = data };                           \
		struct pkt_5tuple pkt;                                            \
		__u32 zero = 0;                                                   \
		const __u32 n_words = (BYTES) / sizeof(__u64);                    \
                                                                                  \
		if (parse_pkt_5tuple(&nh, data_end, &pkt) != 0)                   \
			return XDP_DROP;                                          \
                                                                                  \
		struct rih_bucket *bkt = bpf_map_lookup_elem(&rih_map, &zero);    \
		if (!bkt)                                                         \
			return XDP_DROP;                                          \
                                                                                  \
		__u32 h = xxh32(&pkt, sizeof(pkt), RIH_SEED);                     \
		__u32 bit_pos = h >> (32 - (BITS_SHIFT));                         \
		__u32 word_idx = (bit_pos >> 6) & (n_words - 1);                  \
		__u32 bit_off = bit_pos & 63U;                                    \
		__u32 fp = rih_make_fp(h);                                        \
                                                                                  \
		if (unlikely(!bkt->init))                                         \
			rih_init_bucket(bkt, n_words, word_idx, bit_off, fp);     \
                                                                                  \
		__u64 word = READ_ONCE(bkt->bitmap[word_idx]);                    \
		if (unlikely(((word >> bit_off) & 1ULL) == 0))                    \
			return XDP_ABORTED;                                       \
                                                                                  \
		__u64 prefix_bytes = (__u64)word_idx << 3;                        \
		int pre = bpf_popcnt_mem(bkt->bitmap, prefix_bytes);              \
		if (unlikely(pre < 0))                                            \
			return XDP_ABORTED;                                       \
		__u64 mask = (1ULL << bit_off) - 1ULL;                            \
		__u32 rank = (__u32)pre + bpf_popcnt_u64(word & mask);            \
                                                                                  \
		if (unlikely(rank >= RIH_MAX_ENTRIES))                            \
			return XDP_ABORTED;                                       \
		if (unlikely(bkt->entries[rank].fp != fp))                        \
			return XDP_ABORTED;                                       \
		bkt->entries[rank].pkt_cnt += 1;                                  \
                                                                                  \
		PACKET_COUNT_MAP_UPDATE                                           \
		return XDP_DROP;                                                  \
	}

DEFINE_ENETSTL_RIH(64, 9)
DEFINE_ENETSTL_RIH(256, 11)
DEFINE_ENETSTL_RIH(512, 12)
DEFINE_ENETSTL_RIH(1024, 13)
