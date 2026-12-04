// SPDX-License-Identifier: GPL-2.0
// eNetSTL set-associative LRU Flow Cache NF.
//   lookup  : bpf_find_u16_avx()         (existing eNetSTL API, 16 tags / call)
//   eviction: bpf_reduce_simd_min_u32()  (NEW API, arg-min over W timestamps)
// Programs:
//   xdp_lru_{8,16,32,64}       find_simd + reduce_simd          (mode "eNetSTL")
//   xdp_lru_find_{8,16,32,64}  find_simd + scalar arg-min       (ablation:
//                              isolates the contribution of reduce_simd)

#include "../vmlinux.h"
#include "../common.h"
#include "../xxhash.h"
#include "lru_config.h"

char _license[] SEC("license") = "GPL";

PACKET_COUNT_MAP_DEFINE

extern u32 bpf_find_u16_avx(const u16 *arr, u16 val) __ksym; /* 16 if not found */
extern __u64 bpf_reduce_simd_min_u32(const void *arr, __u32 arr__sz) __ksym;

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct lru_table);
	__uint(max_entries, 1);
} lru_map SEC(".maps");

/* Force a verifier-visible bound on a way index right where it is used.
 * Without the asm barrier clang drops the "& 63" (it "knows" way < W) and
 * checks the bound on a register copy, so the verifier sees an unbounded
 * index ("R9 unbounded memory access") for W >= 32. */
static __always_inline __u32 lru_bound(__u32 v)
{
	asm volatile("%0 &= 63" : "+r"(v));
	return v;
}

#define LRU_FIND_CHUNK(W, C)                                              \
	if (way == (W) && (W) > (C) * 16) {                               \
		__u32 j = bpf_find_u16_avx(&s->tags[(C) * 16], tag);      \
		if (j < 16 && (C) * 16 + j < (W))                         \
			way = (C) * 16 + j;                               \
	}

/* EVICT_SIMD = 1 -> reduce_simd kfunc, 0 -> scalar arg-min (ablation) */
#define DEFINE_ENETSTL_LRU(NAME, W, EVICT_SIMD)                           \
	SEC("xdp") int NAME(struct xdp_md *ctx)                           \
	{                                                                 \
		LATENCY_START_TIMESTAMP_DEFINE                            \
		void *data_end = (void *)(long)ctx->data_end;             \
		void *data = (void *)(long)ctx->data;                     \
		struct hdr_cursor nh = { .pos = data };                   \
		struct pkt_5tuple pkt;                                    \
		__u32 zero = 0;                                           \
                                                                          \
		if (parse_pkt_5tuple(&nh, data_end, &pkt) != 0)           \
			return XDP_DROP;                                  \
		struct lru_table *tbl = bpf_map_lookup_elem(&lru_map, &zero); \
		if (!tbl)                                                 \
			return XDP_DROP;                                  \
                                                                          \
		__u32 clk = ++tbl->clock;                                 \
		__u32 h = xxh32(&pkt, sizeof(pkt),                        \
				LRU_SEED ^ (clk & LRU_FLOW_MASK));        \
		struct lru_set *s = &tbl->sets[h & LRU_SET_MASK];         \
		__u16 tag = lru_make_tag(h);                              \
                                                                          \
		/* lookup: 16 tags per AVX2 compare, unrolled by hand so   \
		 * every pointer offset is a compile-time constant        \
		 * (a variable offset is rejected by the verifier) */     \
		__u32 way = (W);                                          \
		LRU_FIND_CHUNK(W, 0)                                      \
		LRU_FIND_CHUNK(W, 1)                                      \
		LRU_FIND_CHUNK(W, 2)                                      \
		LRU_FIND_CHUNK(W, 3)                                      \
		if (way < (W)) {                                          \
			s->ts[lru_bound(way)] = clk;                      \
			tbl->hits++;                                      \
		} else {                                                  \
			__u32 idx;                                        \
			if (EVICT_SIMD) {                                 \
				__u64 r = bpf_reduce_simd_min_u32(        \
					s->ts, (W) * sizeof(__u32));      \
				idx = (__u32)(r >> 32);                   \
			} else {                                          \
				__u32 best = s->ts[0];                    \
				idx = 0;                                  \
				for (__u32 i = 1; i < (W); i++) {         \
					__u32 v = s->ts[i];               \
					if (v < best) {                   \
						best = v;                 \
						idx = i;                  \
					}                                 \
				}                                         \
			}                                                 \
			if (idx >= LRU_MAX_WAYS)                          \
				return XDP_ABORTED;                       \
			idx = lru_bound(idx);                             \
			s->tags[idx] = tag;                               \
			s->ts[idx] = clk;                                 \
			tbl->misses++;                                    \
		}                                                         \
                                                                          \
		PACKET_COUNT_MAP_UPDATE                                   \
		return XDP_DROP;                                          \
	}

DEFINE_ENETSTL_LRU(xdp_lru_8, 8, 1)
DEFINE_ENETSTL_LRU(xdp_lru_16, 16, 1)
DEFINE_ENETSTL_LRU(xdp_lru_32, 32, 1)
DEFINE_ENETSTL_LRU(xdp_lru_64, 64, 1)

DEFINE_ENETSTL_LRU(xdp_lru_find_8, 8, 0)
DEFINE_ENETSTL_LRU(xdp_lru_find_16, 16, 0)
DEFINE_ENETSTL_LRU(xdp_lru_find_32, 32, 0)
DEFINE_ENETSTL_LRU(xdp_lru_find_64, 64, 0)
