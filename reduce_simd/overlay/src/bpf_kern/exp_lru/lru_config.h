#pragma once

/*
 * Shared configuration for the set-associative LRU Flow Cache NF (exp_lru).
 *
 *   - LRU_SETS sets x W ways (W = 8, 16, 32, 64 is the X axis).
 *   - Each way stores a 16-bit tag and a 32-bit last-access timestamp.
 *   - Packet path: hash 5-tuple -> pick set -> look for the tag
 *       hit : refresh the way's timestamp
 *       miss: evict the way with the SMALLEST timestamp (true LRU), insert.
 *
 * Workload knob (must be identical in eBPF / eNetSTL / Kernel):
 *   BPF_PROG_TEST_RUN replays one packet, so a per-CPU clock is folded into
 *   the hash seed to emulate flow churn:
 *       flow_id = clock & LRU_FLOW_MASK
 *   LRU_FLOW_MASK = 0xffffffff -> every packet is a new flow (100% miss,
 *   eviction on every packet = stress test for reduce_simd). A small mask
 *   (e.g. 0x3ff = 1024 cyclic flows) gives a hit-heavy workload instead.
 *
 * Layout is sized for the maximum way count so every W uses the same struct
 * (~24.6 KB per CPU, below the 32 KB per-CPU array value limit).
 */

#define LRU_SEED 0xec5853U
#define LRU_SETS 64
#define LRU_SET_MASK (LRU_SETS - 1)
#define LRU_MAX_WAYS 64
#ifndef LRU_FLOW_MASK
#define LRU_FLOW_MASK 0xffffffffU
#endif

struct lru_set {
	__u16 tags[LRU_MAX_WAYS];
	__u32 ts[LRU_MAX_WAYS];
};

struct lru_table {
	__u32 clock;
	__u32 hits;
	__u32 misses;
	__u32 pad;
	struct lru_set sets[LRU_SETS];
};

static __always_inline __u16 lru_make_tag(__u32 h)
{
	return (__u16)(h >> 16) | 1U; /* never 0 -> empty ways never match */
}
