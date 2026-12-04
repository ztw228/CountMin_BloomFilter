// SPDX-License-Identifier: GPL-2.0
// Pure eBPF set-associative LRU Flow Cache NF.
//   lookup  : scalar scan of W 16-bit tags
//   eviction: scalar one-pass arg-min over W 32-bit timestamps
// Programs: xdp_lru_{8,16,32,64}

#include "../vmlinux.h"
#include "../common.h"
#include "../xxhash.h"
#include "lru_config.h"

char _license[] SEC("license") = "GPL";

PACKET_COUNT_MAP_DEFINE

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct lru_table);
	__uint(max_entries, 1);
} lru_map SEC(".maps");

#define DEFINE_EBPF_LRU(W)                                                \
	SEC("xdp") int xdp_lru_##W(struct xdp_md *ctx)                    \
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
		/* lookup */                                              \
		__u32 way = (W);                                          \
		for (__u32 i = 0; i < (W); i++) {                         \
			if (s->tags[i] == tag) {                          \
				way = i;                                  \
				break;                                    \
			}                                                 \
		}                                                         \
		if (way < (W)) {                                          \
			s->ts[way] = clk;                                 \
			tbl->hits++;                                      \
		} else {                                                  \
			/* eviction: arg-min timestamp */                 \
			__u32 best = s->ts[0], idx = 0;                   \
			for (__u32 i = 1; i < (W); i++) {                 \
				__u32 v = s->ts[i];                       \
				if (v < best) {                           \
					best = v;                         \
					idx = i;                          \
				}                                         \
			}                                                 \
			if (idx >= LRU_MAX_WAYS)                          \
				return XDP_ABORTED;                       \
			s->tags[idx] = tag;                               \
			s->ts[idx] = clk;                                 \
			tbl->misses++;                                    \
		}                                                         \
                                                                          \
		PACKET_COUNT_MAP_UPDATE                                   \
		return XDP_DROP;                                          \
	}

DEFINE_EBPF_LRU(8)
DEFINE_EBPF_LRU(16)
DEFINE_EBPF_LRU(32)
DEFINE_EBPF_LRU(64)
