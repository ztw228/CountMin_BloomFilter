// SPDX-License-Identifier: GPL-2.0
// Layer 3 Single-API Microbenchmark: eNetSTL hardware POPCNT / AVX2 kfuncs.
// Covers:
//   - xdp_u64_{1,4,8,16} (scalar bpf_popcnt_u64 x N words)
//   - xdp_mem_{64,256,1024,4096} (single bpf_popcnt_mem call over BYTES)

#include "../vmlinux.h"
#include "../common.h"
#include "popcnt_swar.h"

char _license[] SEC("license") = "GPL";

PACKET_COUNT_MAP_DEFINE

extern __u32 bpf_popcnt_u64(__u64 val) __ksym;
extern int bpf_popcnt_mem(const void *mem, __u64 size__sz) __ksym;

#define MAX_MEM_BYTES 4096
#define MAX_MEM_WORDS (MAX_MEM_BYTES / sizeof(__u64))

struct micro_popcnt_state {
	__u32 init;
	__u32 expected;
	__u64 sink;
	__u64 words[MAX_MEM_WORDS];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct micro_popcnt_state);
	__uint(max_entries, 1);
} state_map SEC(".maps");

static __noinline void init_words(struct micro_popcnt_state *st, __u32 n_words)
{
	__u32 exp = 0;

	for (__u32 i = 0; i < MAX_MEM_WORDS; i++) {
		if (i >= n_words)
			break;
		__u64 w = popcnt_test_word(i);
		st->words[i] = w;
		exp += swar_popcnt64(w);
	}
	st->expected = exp;
	st->init = 1;
}

#define DEFINE_ENETSTL_U64_BENCH(N)                                       \
	SEC("xdp") int xdp_u64_##N(struct xdp_md *ctx)                    \
	{                                                                 \
		LATENCY_START_TIMESTAMP_DEFINE                            \
		__u32 zero = 0;                                           \
		struct micro_popcnt_state *st =                           \
			bpf_map_lookup_elem(&state_map, &zero);           \
		if (!st)                                                  \
			return XDP_DROP;                                  \
		if (unlikely(!st->init))                                  \
			init_words(st, N);                                \
		__u32 sum = 0;                                            \
		_Pragma("clang loop unroll(full)")                        \
		for (int i = 0; i < (N); i++)                             \
			sum += bpf_popcnt_u64(READ_ONCE(st->words[i]));   \
		if (unlikely(sum != st->expected))                        \
			return XDP_ABORTED;                               \
		WRITE_ONCE(st->sink, st->sink + sum);                     \
		PACKET_COUNT_MAP_UPDATE                                   \
		return XDP_DROP;                                          \
	}

DEFINE_ENETSTL_U64_BENCH(1)
DEFINE_ENETSTL_U64_BENCH(4)
DEFINE_ENETSTL_U64_BENCH(8)
DEFINE_ENETSTL_U64_BENCH(16)

#define DEFINE_ENETSTL_MEM_BENCH(BYTES)                                   \
	SEC("xdp") int xdp_mem_##BYTES(struct xdp_md *ctx)                \
	{                                                                 \
		LATENCY_START_TIMESTAMP_DEFINE                            \
		__u32 zero = 0;                                           \
		const __u32 n_words = (BYTES) / sizeof(__u64);            \
		struct micro_popcnt_state *st =                           \
			bpf_map_lookup_elem(&state_map, &zero);           \
		if (!st)                                                  \
			return XDP_DROP;                                  \
		if (unlikely(!st->init))                                  \
			init_words(st, n_words);                          \
		int sum = bpf_popcnt_mem(st->words, (BYTES));             \
		if (unlikely(sum < 0 || (__u32)sum != st->expected))      \
			return XDP_ABORTED;                               \
		WRITE_ONCE(st->sink, st->sink + (__u32)sum);              \
		PACKET_COUNT_MAP_UPDATE                                   \
		return XDP_DROP;                                          \
	}

DEFINE_ENETSTL_MEM_BENCH(64)
DEFINE_ENETSTL_MEM_BENCH(256)
DEFINE_ENETSTL_MEM_BENCH(1024)
DEFINE_ENETSTL_MEM_BENCH(4096)
