#pragma once

/*
 * Shared helpers for the reduce_simd unit test and microbenchmarks (BPF side).
 *   - kfunc declarations + result unpack macros
 *   - deterministic xorshift32 data generator
 */

extern __u64 bpf_reduce_simd_min_u32(const void *arr, __u32 arr__sz) __ksym;
extern __u64 bpf_reduce_simd_max_u32(const void *arr, __u32 arr__sz) __ksym;

#define REDUCE_SIMD_ERR (~0ULL)
#define REDUCE_VAL(r) ((__u32)(r))
#define REDUCE_IDX(r) ((__u32)((r) >> 32))
#define REDUCE_PACK(idx, val) (((__u64)(idx) << 32) | (__u64)(__u32)(val))

#define REDUCE_MAX_ELEMS 1024
#define REDUCE_MAX_BYTES (REDUCE_MAX_ELEMS * sizeof(__u32))

static __always_inline __u32 reduce_xorshift32(__u32 *state)
{
	__u32 x = *state;

	x ^= x << 13;
	x ^= x >> 17;
	x ^= x << 5;
	*state = x;
	return x;
}
