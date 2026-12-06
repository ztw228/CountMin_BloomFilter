#pragma once
/*
 * Shared configuration of the Bloom Filter NF (eBPF / eNetSTL / Kernel /
 * built-in BPF bloom map). Include after vmlinux.h and common.h.
 *
 * Bloom filter: one bit array of 2^shift bits, k hash functions
 * (k = 2,4,6,8, same x-axis as Count-min Sketch exp5). Hash i is
 * xxh32(pkt_5tuple, 13 bytes, seed[i]) with the SAME 8 seeds as exp5 and
 * as eNetSTL's SEEDS_VEC, so all three modes set exactly the same bits.
 *
 * Workload (BPF_PROG_TEST_RUN replays one packet, so the key is varied
 * inside the program, identically in every mode):
 *   key = parsed 5-tuple with src_ip replaced by a per-CPU flow id
 *   ins  : flow id = counter++              -> every packet inserts a new key
 *   hit  : flow id = counter++ % n          -> keys 0..n-1 are pre-inserted
 *                                              once (lazy init), 100% hit
 *   miss : flow id = 0x80000000 | counter++ -> never inserted; negatives
 *                                              except Bloom false positives
 * n = 2^(shift-4), i.e. 16 bits per inserted key.
 */

#define BF_DEFAULT_SHIFT 16 /* 65536 bits = 8 KiB */
#define BF_MAX_SHIFT 23 /* 8 Mbit = 1 MiB (largest m in the m-sweep) */
#define BF_MAX_WORDS (1U << (BF_MAX_SHIFT - 5))
#define BF_BITS_PER_KEY_SHIFT 4 /* n = m / 16 */
#define BF_MISS_TAG 0x80000000U

/* value of the bitmap map: ARRAY (not PERCPU) so the 1 MiB m-sweep fits;
 * every benchmark runs pinned on one CPU, so there is no sharing. */
struct bf_bitmap {
	__u32 w[BF_MAX_WORDS];
};

/* per-CPU run state */
struct bf_state {
	__u32 init; /* hit workload: keys 0..n-1 inserted */
	__u32 ctr; /* flow id counter */
	__u64 pos; /* #positive lookups (hit/miss workloads) */
	__u64 sink;
};

static __u32 bf_seeds[8] = {
	0xec5853, 0xec5859, 0xec5861, 0xec587f,
	0xec58a7, 0xec58b3, 0xec58c7, 0xec58d1,
};

#define BF_MAPS_DEFINE                                                  \
	struct {                                                        \
		__uint(type, BPF_MAP_TYPE_ARRAY);                       \
		__type(key, __u32);                                     \
		__type(value, struct bf_bitmap);                        \
		__uint(max_entries, 1);                                 \
	} bf_bitmap_map SEC(".maps");                                   \
	struct {                                                        \
		__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);                \
		__type(key, __u32);                                     \
		__type(value, struct bf_state);                         \
		__uint(max_entries, 1);                                 \
	} bf_state_map SEC(".maps");

/* 13-byte 5-tuple padded to 16 bytes: the hash only reads the 13 bytes;
 * the Kernel (static custom map) and built-in bloom map use all 16 as key */
struct bf_key {
	struct pkt_5tuple pkt;
	__u8 pad[3];
} __attribute__((packed));

/* parse the (constant) test packet; the caller installs the flow id */
static __always_inline int bf_parse(struct xdp_md *ctx, struct bf_key *key)
{
	void *data_end = (void *)(long)ctx->data_end;
	void *data = (void *)(long)ctx->data;
	struct hdr_cursor nh = { .pos = data };

	key->pad[0] = key->pad[1] = key->pad[2] = 0;
	return parse_pkt_5tuple(&nh, data_end, &key->pkt);
}

/* context of the lazy-init bpf_loop: the parsed packet is the template,
 * only src_ip changes, so init keys == the keys the hit workload builds */
struct bf_init_ctx {
	struct bf_key base;
	__u32 err;
};

#define BF_N(S) (1U << ((S) - BF_BITS_PER_KEY_SHIFT))
#define BF_BYTES(S) (1U << ((S) - 3))

/*
 * BF_DEFINE_PROGS(PFX, SETFN, TESTFN, K, S) defines
 *   PFX_ins_kK_sS, PFX_hit_kK_sS, PFX_miss_kK_sS
 * SETFN / TESTFN(struct bf_bitmap *bm, struct bf_key *key, K, S) are the
 * mode-specific Bloom operations (TESTFN returns 1 = maybe present).
 * The file must define BF_MAPS_DEFINE and PACKET_COUNT_MAP_DEFINE first.
 */
#define BF_DEFINE_PROGS(PFX, SETFN, TESTFN, K, S)                             \
	static long PFX##_init_cb_k##K##_s##S(__u64 idx, void *data)          \
	{                                                                     \
		struct bf_init_ctx *c = data;                                 \
		struct bf_key key = c->base;                                  \
		__u32 zero = 0;                                               \
		struct bf_bitmap *bm =                                        \
			bpf_map_lookup_elem(&bf_bitmap_map, &zero);           \
		if (!bm) {                                                    \
			c->err = 1;                                           \
			return 1;                                             \
		}                                                             \
		key.pkt.src_ip = (__u32)idx;                                  \
		SETFN(bm, &key, K, S);                                        \
		return 0;                                                     \
	}                                                                     \
	static __always_inline int PFX##_prep_k##K##_s##S(                    \
		struct xdp_md *ctx, struct bf_key *key, struct bf_state **pst, \
		struct bf_bitmap **pbm)                                       \
	{                                                                     \
		__u32 zero = 0;                                               \
		*pst = bpf_map_lookup_elem(&bf_state_map, &zero);             \
		*pbm = bpf_map_lookup_elem(&bf_bitmap_map, &zero);            \
		if (!*pst || !*pbm)                                           \
			return -1;                                            \
		if (bf_parse(ctx, key) != 0)                                  \
			return -1;                                            \
		return 0;                                                     \
	}                                                                     \
	static __always_inline int PFX##_init_k##K##_s##S(                    \
		struct bf_state *st, const struct bf_key *base)               \
	{                                                                     \
		struct bf_init_ctx c = { .base = *base, .err = 0 };           \
		if (st->init)                                                 \
			return 0;                                             \
		bpf_loop(BF_N(S), PFX##_init_cb_k##K##_s##S, &c, 0);          \
		if (c.err)                                                    \
			return -1;                                            \
		st->init = 1;                                                 \
		return 0;                                                     \
	}                                                                     \
	SEC("xdp") int PFX##_ins_k##K##_s##S(struct xdp_md *ctx)              \
	{                                                                     \
		LATENCY_START_TIMESTAMP_DEFINE                                \
		struct bf_key key;                                            \
		struct bf_state *st;                                          \
		struct bf_bitmap *bm;                                         \
		if (PFX##_prep_k##K##_s##S(ctx, &key, &st, &bm))              \
			return XDP_DROP;                                      \
		key.pkt.src_ip = st->ctr++;                                   \
		st->sink += SETFN(bm, &key, K, S);                            \
		PACKET_COUNT_MAP_UPDATE                                       \
		return XDP_DROP;                                              \
	}                                                                     \
	SEC("xdp") int PFX##_hit_k##K##_s##S(struct xdp_md *ctx)              \
	{                                                                     \
		LATENCY_START_TIMESTAMP_DEFINE                                \
		struct bf_key key;                                            \
		struct bf_state *st;                                          \
		struct bf_bitmap *bm;                                         \
		__u32 r;                                                      \
		if (PFX##_prep_k##K##_s##S(ctx, &key, &st, &bm))              \
			return XDP_DROP;                                      \
		if (unlikely(PFX##_init_k##K##_s##S(st, &key)))               \
			return XDP_ABORTED;                                   \
		key.pkt.src_ip = st->ctr++ & (BF_N(S) - 1);                   \
		r = TESTFN(bm, &key, K, S);                                   \
		if (unlikely(r != 1)) /* false negative = bug */              \
			return XDP_ABORTED;                                   \
		st->pos += r;                                                 \
		PACKET_COUNT_MAP_UPDATE                                       \
		return XDP_DROP;                                              \
	}                                                                     \
	SEC("xdp") int PFX##_miss_k##K##_s##S(struct xdp_md *ctx)             \
	{                                                                     \
		LATENCY_START_TIMESTAMP_DEFINE                                \
		struct bf_key key;                                            \
		struct bf_state *st;                                          \
		struct bf_bitmap *bm;                                         \
		__u32 r;                                                      \
		if (PFX##_prep_k##K##_s##S(ctx, &key, &st, &bm))              \
			return XDP_DROP;                                      \
		if (unlikely(PFX##_init_k##K##_s##S(st, &key)))               \
			return XDP_ABORTED;                                   \
		key.pkt.src_ip = BF_MISS_TAG | (st->ctr++ & ~BF_MISS_TAG);    \
		r = TESTFN(bm, &key, K, S);                                   \
		if (unlikely(r > 1))                                          \
			return XDP_ABORTED;                                   \
		st->pos += r;                                                 \
		PACKET_COUNT_MAP_UPDATE                                       \
		return XDP_DROP;                                              \
	}

/* the k/m grid used by every mode: k = 2,4,6,8 at m = 2^16, plus the
 * m-sweep (k = 8, m = 2^12 .. 2^23) for the modes that support it */
#define BF_DEFINE_K_GRID(PFX, SETFN, TESTFN)          \
	BF_DEFINE_PROGS(PFX, SETFN, TESTFN, 2, 16)    \
	BF_DEFINE_PROGS(PFX, SETFN, TESTFN, 4, 16)    \
	BF_DEFINE_PROGS(PFX, SETFN, TESTFN, 6, 16)    \
	BF_DEFINE_PROGS(PFX, SETFN, TESTFN, 8, 16)
#define BF_DEFINE_M_GRID(PFX, SETFN, TESTFN)          \
	BF_DEFINE_PROGS(PFX, SETFN, TESTFN, 8, 12)    \
	BF_DEFINE_PROGS(PFX, SETFN, TESTFN, 8, 14)    \
	BF_DEFINE_PROGS(PFX, SETFN, TESTFN, 8, 18)    \
	BF_DEFINE_PROGS(PFX, SETFN, TESTFN, 8, 20)    \
	BF_DEFINE_PROGS(PFX, SETFN, TESTFN, 8, 23)
