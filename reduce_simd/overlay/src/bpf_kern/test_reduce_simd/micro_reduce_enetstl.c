// SPDX-License-Identifier: GPL-2.0
// Layer 3 Single-API Microbenchmark: eNetSTL bpf_reduce_simd_min_u32 (AVX2).
// Covers:
//   - xdp_min_{8,16,32,64,128,256,1024}  (one kfunc call over N elements)
// Same data layout / expected value as micro_reduce_ebpf.c (min at the last
// element = worst case for the SIMD index pass).

#include "../vmlinux.h"
#include "../common.h"
#include "reduce_ref.h"

char _license[] SEC("license") = "GPL";

PACKET_COUNT_MAP_DEFINE

struct micro_reduce_state {
	__u32 init;
	__u32 pad;
	__u64 expected;
	__u64 sink;
	__u32 a[REDUCE_MAX_ELEMS];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct micro_reduce_state);
	__uint(max_entries, 1);
} state_map SEC(".maps");

static __noinline void init_arr(struct micro_reduce_state *st, __u32 n)
{
	__u32 seed = 0x2545F491U;

	for (__u32 i = 0; i < REDUCE_MAX_ELEMS; i++)
		st->a[i] = (reduce_xorshift32(&seed) >> 1) | 1U; /* never 0 */
	if (n == 0 || n > REDUCE_MAX_ELEMS)
		return;
	st->a[n - 1] = 0;
	st->expected = REDUCE_PACK(n - 1, 0);
	st->init = 1;
}

#define DEFINE_ENETSTL_MIN_BENCH(N)                                       \
	SEC("xdp") int xdp_min_##N(struct xdp_md *ctx)                    \
	{                                                                 \
		LATENCY_START_TIMESTAMP_DEFINE                            \
		__u32 zero = 0;                                           \
		struct micro_reduce_state *st =                           \
			bpf_map_lookup_elem(&state_map, &zero);           \
		if (!st)                                                  \
			return XDP_DROP;                                  \
		if (unlikely(!st->init))                                  \
			init_arr(st, N);                                  \
		__u64 r = bpf_reduce_simd_min_u32(st->a,                  \
						  (N) * sizeof(__u32));   \
		if (unlikely(r != st->expected))                          \
			return XDP_ABORTED;                               \
		WRITE_ONCE(st->sink, st->sink + r);                       \
		PACKET_COUNT_MAP_UPDATE                                   \
		return XDP_DROP;                                          \
	}

DEFINE_ENETSTL_MIN_BENCH(8)
DEFINE_ENETSTL_MIN_BENCH(16)
DEFINE_ENETSTL_MIN_BENCH(32)
DEFINE_ENETSTL_MIN_BENCH(64)
DEFINE_ENETSTL_MIN_BENCH(128)
DEFINE_ENETSTL_MIN_BENCH(256)
DEFINE_ENETSTL_MIN_BENCH(1024)
