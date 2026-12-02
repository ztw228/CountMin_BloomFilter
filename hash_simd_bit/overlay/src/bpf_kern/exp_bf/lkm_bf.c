// SPDX-License-Identifier: GPL-2.0
// Kernel/LKM Bloom Filter NF XDP wrapper (uses BPF_MAP_TYPE_STATIC_CUSTOM_MAP).
// Load src/LKMs/exp_bf/bf_{2,4,6,8}.ko before running xdp_set or xdp_test_hit.

#include "../vmlinux.h"
#include "../common.h"

char _license[] SEC("license") = "GPL";

PACKET_COUNT_MAP_DEFINE

struct pkt_5tuple_with_pad {
	struct pkt_5tuple pkt;
	uint8_t __pad[3];
} __attribute__((packed));

struct {
	__uint(type, BPF_MAP_TYPE_STATIC_CUSTOM_MAP);
	__type(key, struct pkt_5tuple_with_pad);
	__type(value, __u32);
	__uint(max_entries, 1);
} bf_lkm SEC(".maps");

struct lkm_init_state {
	__u32 init;
	__u32 sink;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct lkm_init_state);
	__uint(max_entries, 1);
} lkm_state_map SEC(".maps");

SEC("xdp")
int xdp_set(struct xdp_md *ctx)
{
	LATENCY_START_TIMESTAMP_DEFINE
	void *data_end = (void *)(long)ctx->data_end;
	void *data = (void *)(long)ctx->data;
	struct hdr_cursor nh = { .pos = data };
	struct pkt_5tuple_with_pad pkt = {};
	__u32 val = 1;

	if (parse_pkt_5tuple(&nh, data_end, &pkt.pkt) != 0)
		return XDP_DROP;

	if (bpf_map_update_elem(&bf_lkm, &pkt, &val, 0) < 0)
		return XDP_ABORTED;

	PACKET_COUNT_MAP_UPDATE
	return XDP_DROP;
}

SEC("xdp")
int xdp_test_hit(struct xdp_md *ctx)
{
	LATENCY_START_TIMESTAMP_DEFINE
	void *data_end = (void *)(long)ctx->data_end;
	void *data = (void *)(long)ctx->data;
	struct hdr_cursor nh = { .pos = data };
	struct pkt_5tuple_with_pad pkt = {};
	__u32 zero = 0;

	if (parse_pkt_5tuple(&nh, data_end, &pkt.pkt) != 0)
		return XDP_DROP;

	struct lkm_init_state *st = bpf_map_lookup_elem(&lkm_state_map, &zero);
	if (!st)
		return XDP_DROP;

	if (unlikely(!st->init)) {
		__u32 val = 1;
		if (bpf_map_update_elem(&bf_lkm, &pkt, &val, 0) < 0)
			return XDP_ABORTED;
		st->init = 1;
	}

	__u32 *hit = bpf_map_lookup_elem(&bf_lkm, &pkt);
	if (unlikely(!hit))
		return XDP_ABORTED;

	WRITE_ONCE(st->sink, st->sink + *hit);
	PACKET_COUNT_MAP_UPDATE
	return XDP_DROP;
}
