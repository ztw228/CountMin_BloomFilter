// SPDX-License-Identifier: GPL-2.0
// Kernel/LKM Wide-Bitmap Rank-Indexed Hashing (RIH) XDP wrapper.
// Load src/LKMs/exp_rih/rih_{64,256,512,1024}.ko before running xdp_main.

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
} rih_lkm SEC(".maps");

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

	__u32 *cnt = bpf_map_lookup_elem(&rih_lkm, &pkt);
	if (unlikely(!cnt))
		return XDP_ABORTED;

	PACKET_COUNT_MAP_UPDATE
	return XDP_DROP;
}
