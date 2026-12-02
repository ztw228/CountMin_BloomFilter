// SPDX-License-Identifier: GPL-2.0
// Linux 6.6 Native Built-in BPF_MAP_TYPE_BLOOM_FILTER baseline (k = 2, 4, 6, 8).
// Uses kernel/bpf/bloom_filter.c (jhash + atomic set_bit / test_bit).
// max_entries is chosen so roundup_pow_of_two(max_entries * k * 7 / 5) == 65536 bits (8 KB),
// matching the exact 8 KB bitmap footprint of Pure eBPF, eNetSTL, and Kernel LKM.

#include "../vmlinux.h"
#include "../common.h"

char _license[] SEC("license") = "GPL";

PACKET_COUNT_MAP_DEFINE

struct native_init_state {
	__u32 init;
	__u32 sink;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct native_init_state);
	__uint(max_entries, 1);
} native_state_map SEC(".maps");

#define DEFINE_NATIVE_BF_MAP(K, MAX_ENTRIES)                       \
	struct {                                                   \
		__uint(type, BPF_MAP_TYPE_BLOOM_FILTER);           \
		__type(value, struct pkt_5tuple);                  \
		__uint(max_entries, MAX_ENTRIES);                  \
		__uint(map_extra, K);                              \
	} native_bf_map_##K SEC(".maps");

/* All four allocate exact 65536-bit (8 KB) bitsets inside Linux kernel */
DEFINE_NATIVE_BF_MAP(2, 16384)
DEFINE_NATIVE_BF_MAP(4, 8192)
DEFINE_NATIVE_BF_MAP(6, 6000)
DEFINE_NATIVE_BF_MAP(8, 4096)

#define DEFINE_NATIVE_BF_PROGS(K)                                             \
	SEC("xdp") int xdp_set_##K(struct xdp_md *ctx)                        \
	{                                                                     \
		LATENCY_START_TIMESTAMP_DEFINE                                \
		void *data_end = (void *)(long)ctx->data_end;                 \
		void *data = (void *)(long)ctx->data;                         \
		struct hdr_cursor nh = { .pos = data };                       \
		struct pkt_5tuple pkt;                                        \
		if (parse_pkt_5tuple(&nh, data_end, &pkt) != 0)               \
			return XDP_DROP;                                      \
		if (bpf_map_push_elem(&native_bf_map_##K, &pkt, BPF_ANY) != 0)\
			return XDP_ABORTED;                                   \
		PACKET_COUNT_MAP_UPDATE                                       \
		return XDP_DROP;                                              \
	}                                                                     \
	SEC("xdp") int xdp_test_hit_##K(struct xdp_md *ctx)                   \
	{                                                                     \
		LATENCY_START_TIMESTAMP_DEFINE                                \
		void *data_end = (void *)(long)ctx->data_end;                 \
		void *data = (void *)(long)ctx->data;                         \
		struct hdr_cursor nh = { .pos = data };                       \
		struct pkt_5tuple pkt;                                        \
		__u32 zero = 0;                                               \
		if (parse_pkt_5tuple(&nh, data_end, &pkt) != 0)               \
			return XDP_DROP;                                      \
		struct native_init_state *st =                                \
			bpf_map_lookup_elem(&native_state_map, &zero);        \
		if (!st)                                                      \
			return XDP_DROP;                                      \
		if (unlikely(!st->init)) {                                    \
			if (bpf_map_push_elem(&native_bf_map_##K, &pkt,       \
					      BPF_ANY) != 0)                  \
				return XDP_ABORTED;                           \
			st->init = 1;                                         \
		}                                                             \
		long ret = bpf_map_peek_elem(&native_bf_map_##K, &pkt);       \
		if (unlikely(ret != 0))                                       \
			return XDP_ABORTED;                                   \
		WRITE_ONCE(st->sink, st->sink + 1);                           \
		PACKET_COUNT_MAP_UPDATE                                       \
		return XDP_DROP;                                              \
	}

DEFINE_NATIVE_BF_PROGS(2)
DEFINE_NATIVE_BF_PROGS(4)
DEFINE_NATIVE_BF_PROGS(6)
DEFINE_NATIVE_BF_PROGS(8)
