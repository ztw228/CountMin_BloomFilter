// SPDX-License-Identifier: GPL-2.0
// Kernel/LKM set-associative LRU Flow Cache XDP wrapper.
// Load src/LKMs/exp_lru/lru_{8,16,32,64}.ko before running xdp_main.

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
} lru_lkm SEC(".maps");

SEC("xdp")
int xdp_main(struct xdp_md *ctx)
{
	LATENCY_START_TIMESTAMP_DEFINE
	void *data_end = (void *)(long)ctx->data_end;
	void *data = (void *)(long)ctx->data;
	struct hdr_cursor nh = { .pos = data };
	struct pkt_5tuple_with_pad pkt = {};

	if (parse_pkt_5tuple(&nh, data_end, &pkt.pkt) != 0)
		return XDP_DROP;

	__u32 *clk = bpf_map_lookup_elem(&lru_lkm, &pkt);
	if (unlikely(!clk))
		return XDP_ABORTED;

	PACKET_COUNT_MAP_UPDATE
	return XDP_DROP;
}
