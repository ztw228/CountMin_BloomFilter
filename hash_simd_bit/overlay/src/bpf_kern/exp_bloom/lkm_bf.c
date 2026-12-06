// SPDX-License-Identifier: GPL-2.0
// Bloom Filter NF - Kernel (LKM) mode XDP wrapper.
// The Bloom filter lives in exp_bloom/bf_{2,4,6,8}.ko, registered as a
// BPF_MAP_TYPE_STATIC_CUSTOM_MAP (same mechanism as exp5 sk_cm_*.ko):
//   bpf_map_update_elem(key)  -> insert (hash_simd_bit_set, direct C call)
//   bpf_map_lookup_elem(key)  -> non-NULL if maybe present
// k is fixed by the loaded module, so the program name only selects the op;
// the _kK suffix is kept so the configs look like the other modes.
// m is fixed to 2^16 bits inside the module (no m-sweep for this mode).

#include "../vmlinux.h"
#include "../common.h"
#include "bf_config.h"

char _license[] SEC("license") = "GPL";

PACKET_COUNT_MAP_DEFINE
BF_MAPS_DEFINE

struct {
	__uint(type, BPF_MAP_TYPE_STATIC_CUSTOM_MAP);
	__type(key, struct bf_key);
	__type(value, __u32);
	__uint(max_entries, 1);
} bf_lkm SEC(".maps");

static __always_inline __u32 lkm_bf_set(struct bf_bitmap *bm,
					struct bf_key *key, const __u32 K,
					const __u32 S)
{
	__u32 one = 1;

	return bpf_map_update_elem(&bf_lkm, key, &one, 0) == 0;
}

static __always_inline __u32 lkm_bf_test(struct bf_bitmap *bm,
					 struct bf_key *key, const __u32 K,
					 const __u32 S)
{
	return bpf_map_lookup_elem(&bf_lkm, key) != NULL;
}

BF_DEFINE_K_GRID(lkm_bf, lkm_bf_set, lkm_bf_test)
