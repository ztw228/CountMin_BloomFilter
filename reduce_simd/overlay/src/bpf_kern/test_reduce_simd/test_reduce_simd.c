// SPDX-License-Identifier: GPL-2.0
// Layer 1 & 2 Unit Test for eNetSTL reduce_simd kfuncs:
//   - bpf_reduce_simd_min_u32
//   - bpf_reduce_simd_max_u32
// Every result (value AND first-occurrence index) is cross-checked against a
// scalar eBPF reference.
// Returns XDP_PASS (retval=2) if all 5 test groups pass; XDP_ABORTED (0) on failure.

#include "../vmlinux.h"
#include "../common.h"
#include "reduce_ref.h"

char _license[] SEC("license") = "GPL";

PACKET_COUNT_MAP_DEFINE

struct reduce_test_buf {
	__u32 a[REDUCE_MAX_ELEMS];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct reduce_test_buf);
	__uint(max_entries, 1);
} test_buf_map SEC(".maps");

/* Scalar reference: first occurrence of the min / max (unsigned compare).
 * Uses bpf_loop() so the verifier checks the loop body once instead of
 * walking every iteration (the unrolled version hit "sequence of 8193 jumps
 * is too complex" on Linux 6.6). */
struct ref_ctx {
	struct reduce_test_buf *b;
	__u32 best;
	__u32 idx;
	__u32 is_max;
};

static int ref_cb(__u32 i, void *data)
{
	struct ref_ctx *c = data;
	__u32 j = i + 1;

	if (j >= REDUCE_MAX_ELEMS)
		return 1;
	__u32 v = c->b->a[j];
	if (c->is_max ? v > c->best : v < c->best) {
		c->best = v;
		c->idx = j;
	}
	return 0;
}

static __noinline __u64 ref_reduce(struct reduce_test_buf *b, __u32 n,
				   __u32 is_max)
{
	struct ref_ctx c;

	if (n == 0 || n > REDUCE_MAX_ELEMS)
		return REDUCE_SIMD_ERR;
	c.b = b;
	c.best = b->a[0];
	c.idx = 0;
	c.is_max = is_max;
	bpf_loop(n - 1, ref_cb, &c, 0);
	return REDUCE_PACK(c.idx, c.best);
}

/* dist 0: full-range random (high bit often set)
 * dist 1: values 0..15 (many duplicates -> first-occurrence index matters)
 * dist 2: alternating 0x7fffffff / 0x80000000 (signed-compare trap) */
static __noinline void fill(struct reduce_test_buf *b, __u32 dist, __u32 seed)
{
	__u32 st = seed | 1U;

	for (__u32 i = 0; i < REDUCE_MAX_ELEMS; i++) {
		__u32 r = reduce_xorshift32(&st);
		if (dist == 0)
			b->a[i] = r;
		else if (dist == 1)
			b->a[i] = r & 0xFU;
		else
			b->a[i] = (i & 1U) ? 0x80000000U : 0x7fffffffU;
	}
}

/* Check both kfuncs on the first n elements. */
static __noinline int check_n(struct reduce_test_buf *b, __u32 n)
{
	if (n == 0 || n > REDUCE_MAX_ELEMS)
		return -1;
	__u32 bytes = n * sizeof(__u32);
	if (bytes > REDUCE_MAX_BYTES)
		return -1;

	if (bpf_reduce_simd_min_u32(b->a, bytes) != ref_reduce(b, n, 0))
		return -1;
	if (bpf_reduce_simd_max_u32(b->a, bytes) != ref_reduce(b, n, 1))
		return -1;
	return 0;
}

SEC("xdp")
int xdp_main(struct xdp_md *ctx)
{
	LATENCY_START_TIMESTAMP_DEFINE
	__u32 zero = 0;
	struct reduce_test_buf *b = bpf_map_lookup_elem(&test_buf_map, &zero);

	if (!b)
		return XDP_ABORTED;

	/* Sizes cover: scalar-only path (<8), exactly one vector, 16-wide main
	 * loop, the extra 8-wide step, every tail length, and the 1024 cap. */
	const __u32 sizes[17] = {
		1, 2, 7, 8, 9, 15, 16, 17, 24, 31, 32, 33, 64, 100, 255, 256, 1024,
	};

	/* Check 1-3: three value distributions x 17 sizes x {min, max} */
	for (__u32 dist = 0; dist < 3; dist++) {
		fill(b, dist, 0x9e3779b9U + dist);
		for (int i = 0; i < 17; i++) {
			if (check_n(b, sizes[i]) != 0)
				return XDP_ABORTED;
		}
	}

	/* Check 4: extreme placed at the very last element (found only by the
	 * scalar tail / last vector of pass 2) and all-equal input (index 0). */
	fill(b, 0, 0x1234567U);
	b->a[32] = 0;          /* n = 33: tail position */
	b->a[255] = 0xffffffffU; /* n = 256: last lane of last vector */
	if (check_n(b, 33) != 0 || check_n(b, 256) != 0)
		return XDP_ABORTED;
	if (bpf_reduce_simd_min_u32(b->a, 33 * 4) != REDUCE_PACK(32, 0))
		return XDP_ABORTED;
	if (bpf_reduce_simd_max_u32(b->a, 256 * 4) != REDUCE_PACK(255, 0xffffffffU))
		return XDP_ABORTED;

	for (__u32 i = 0; i < REDUCE_MAX_ELEMS; i++)
		b->a[i] = 7;
	if (bpf_reduce_simd_min_u32(b->a, REDUCE_MAX_BYTES) != REDUCE_PACK(0, 7))
		return XDP_ABORTED;
	if (bpf_reduce_simd_max_u32(b->a, REDUCE_MAX_BYTES) != REDUCE_PACK(0, 7))
		return XDP_ABORTED;

	/* Check 5: invalid sizes must return REDUCE_SIMD_ERR */
	if (bpf_reduce_simd_min_u32(b->a, 0) != REDUCE_SIMD_ERR)
		return XDP_ABORTED;
	if (bpf_reduce_simd_max_u32(b->a, 6) != REDUCE_SIMD_ERR) /* not a multiple of 4 */
		return XDP_ABORTED;

	PACKET_COUNT_MAP_UPDATE
	return XDP_PASS;
}
