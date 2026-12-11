#pragma once
/*
 * Single-API microbenchmark of hash_simd_bit (same layout as popcnt /
 * reduce_simd Phase 1): no Bloom-filter workload, only the API operation.
 *
 *   set_kK  : hash one 13-byte key K times and set the K bits
 *             (eBPF: K scalar xxh32 + OR; eNetSTL: bpf_hash_simd_bit_set)
 *   test_kK : hash one key K times and test the K bits on an ALL-ONES
 *             bitmap, so every one of the K bits is always read (no early
 *             exit possible): this is the raw cost of the API, not of a
 *             Bloom lookup.
 *   noop    : harness + map lookup floor
 *
 * K = 1..8, bitmap 2^16 bits (8 KiB, fits in L1), key = constant 5-tuple
 * with src_ip = per-CPU counter (a new key every packet).
 * Seeds / bit positions are identical to exp_bloom (bf_config.h).
 */
#include "../exp_bloom/bf_config.h"

#define MH_SHIFT 16
#define MH_WORDS (1U << (MH_SHIFT - 5))
#define MH_BYTES (MH_WORDS * 4)

struct mh_bitmap {
	__u32 w[MH_WORDS];
};

struct mh_state {
	__u32 init; /* test: bitmap filled with ones */
	__u32 ctr;
	__u64 sink;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, struct mh_bitmap);
	__uint(max_entries, 1);
} mh_bitmap_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct mh_state);
	__uint(max_entries, 1);
} mh_state_map SEC(".maps");

static __always_inline void mh_key(struct pkt_5tuple *p, __u32 c)
{
	p->src_ip = c;
	p->dst_ip = 0x0a000002U;
	p->src_port = 1234;
	p->dst_port = 80;
	p->proto = 6;
}

/* bpf_loop ctx must be a stack pointer: look the bitmap up in the callback */
struct mh_fill_ctx {
	__u32 err;
};

static long mh_fill_cb(__u64 idx, void *data)
{
	struct mh_fill_ctx *c = data;
	__u32 zero = 0;
	struct mh_bitmap *bm = bpf_map_lookup_elem(&mh_bitmap_map, &zero);

	if (!bm) {
		c->err = 1;
		return 1;
	}
	bm->w[idx & (MH_WORDS - 1)] = ~0U;
	return 0;
}

/* SETFN(bm, key, K) returns #new bits; TESTFN(bm, key, K) returns 1/0 */
#define MH_DEFINE_PROGS(PFX, SETFN, TESTFN, K)                                 \
	SEC("xdp") int PFX##_set_k##K(struct xdp_md *ctx)                      \
	{                                                                      \
		LATENCY_START_TIMESTAMP_DEFINE                                 \
		__u32 zero = 0;                                                \
		struct pkt_5tuple key;                                         \
		struct mh_state *st = bpf_map_lookup_elem(&mh_state_map, &zero); \
		struct mh_bitmap *bm = bpf_map_lookup_elem(&mh_bitmap_map, &zero); \
		if (!st || !bm)                                                \
			return XDP_DROP;                                       \
		mh_key(&key, st->ctr++);                                       \
		st->sink += SETFN(bm, &key, K);                                \
		PACKET_COUNT_MAP_UPDATE                                        \
		return XDP_DROP;                                               \
	}                                                                      \
	SEC("xdp") int PFX##_test_k##K(struct xdp_md *ctx)                     \
	{                                                                      \
		LATENCY_START_TIMESTAMP_DEFINE                                 \
		__u32 zero = 0, r;                                             \
		struct pkt_5tuple key;                                         \
		struct mh_state *st = bpf_map_lookup_elem(&mh_state_map, &zero); \
		struct mh_bitmap *bm = bpf_map_lookup_elem(&mh_bitmap_map, &zero); \
		if (!st || !bm)                                                \
			return XDP_DROP;                                       \
		if (unlikely(!st->init)) {                                     \
			struct mh_fill_ctx fc = { .err = 0 };                  \
			bpf_loop(MH_WORDS, mh_fill_cb, &fc, 0);                \
			if (fc.err)                                            \
				return XDP_ABORTED;                            \
			st->init = 1;                                          \
		}                                                              \
		mh_key(&key, st->ctr++);                                       \
		r = TESTFN(bm, &key, K);                                       \
		if (unlikely(r != 1)) /* all-ones bitmap: must be 1 */         \
			return XDP_ABORTED;                                    \
		st->sink += r;                                                 \
		PACKET_COUNT_MAP_UPDATE                                        \
		return XDP_DROP;                                               \
	}

#define MH_DEFINE_ALL(PFX, SETFN, TESTFN)   \
	MH_DEFINE_PROGS(PFX, SETFN, TESTFN, 1) \
	MH_DEFINE_PROGS(PFX, SETFN, TESTFN, 2) \
	MH_DEFINE_PROGS(PFX, SETFN, TESTFN, 3) \
	MH_DEFINE_PROGS(PFX, SETFN, TESTFN, 4) \
	MH_DEFINE_PROGS(PFX, SETFN, TESTFN, 5) \
	MH_DEFINE_PROGS(PFX, SETFN, TESTFN, 6) \
	MH_DEFINE_PROGS(PFX, SETFN, TESTFN, 7) \
	MH_DEFINE_PROGS(PFX, SETFN, TESTFN, 8)

#define MH_DEFINE_NOOP(PFX)                                                    \
	SEC("xdp") int PFX##_noop(struct xdp_md *ctx)                          \
	{                                                                      \
		LATENCY_START_TIMESTAMP_DEFINE                                 \
		__u32 zero = 0;                                                \
		struct mh_state *st = bpf_map_lookup_elem(&mh_state_map, &zero); \
		if (!st)                                                       \
			return XDP_DROP;                                       \
		st->sink += st->ctr++;                                         \
		PACKET_COUNT_MAP_UPDATE                                        \
		return XDP_DROP;                                               \
	}
