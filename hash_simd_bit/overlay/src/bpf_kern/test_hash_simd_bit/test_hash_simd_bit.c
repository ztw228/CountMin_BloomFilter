// SPDX-License-Identifier: GPL-2.0
// Unit test of the hash_simd_bit kfuncs against a scalar eBPF reference.
// Run:  bench_xdp test_hash_simd_bit.o 1 1 0 xdp_test_hsb
// Pass: retval=2 (XDP_PASS). Fail: retval=1 (XDP_DROP), the failing check
//       id and its index are printed with bpf_printk (trace_pipe) and kept
//       in the .bss variables fail_code / fail_idx.
//
//  T1  hash equivalence : bpf_hash_simd_u32x8 == scalar xxh32(13 B, seed[i])
//      for 8 lanes x 4096 keys
//  T2  for k = 1..8 on a 4096-bit bitmap:
//      a) insert 256 keys with the kfunc and with the scalar reference into
//         two bitmaps: the "newly set bits" return value must be equal for
//         every key, and both bitmaps must be bit-identical afterwards
//      b) every inserted key must test positive (no false negative)
//      c) 768 non-inserted keys: kfunc test == scalar reference test
//         (so the false positives are the very same keys)
//      b) and c) are checked for both bpf_hash_simd_bit_test (gather) and
//      bpf_hash_simd_bit_test_scalar (no gather)
//  T3  invalid arguments (k = 0, k = 9, size 2 B, size 6 B) return ~0U

#include "../vmlinux.h"
#include "../common.h"
#include "../xxhash.h"

char _license[] SEC("license") = "GPL";

PACKET_COUNT_MAP_DEFINE

extern __u32 bpf_hash_simd_bit_set(const struct pkt_5tuple *buf, void *bitmap,
				   __u32 bitmap__sz, __u32 hash_num) __ksym;
extern __u32 bpf_hash_simd_bit_test(const struct pkt_5tuple *buf,
				    const void *bitmap, __u32 bitmap__sz,
				    __u32 hash_num) __ksym;
extern __u32 bpf_hash_simd_bit_test_scalar(const struct pkt_5tuple *buf,
					   const void *bitmap,
					   __u32 bitmap__sz,
					   __u32 hash_num) __ksym;
extern int bpf_hash_simd_u32x8(const struct pkt_5tuple *buf, void *out,
			       __u32 out__sz) __ksym;

#define T_SHIFT 12
#define T_WORDS (1U << (T_SHIFT - 5))
#define T_BYTES (T_WORDS * 4)
#define T_INS 256
#define T_PER_K 1024
#define HSB_ERR (~0U)

/* non-static: a static const-able array next to bpf_printk strings gets a
 * broken .rodata BTF offset with clang 14 ("Invalid offset") */
__u32 seeds[8] = {
	0xec5853, 0xec5859, 0xec5861, 0xec587f,
	0xec58a7, 0xec58b3, 0xec58c7, 0xec58d1,
};

struct t_maps {
	__u32 ref[T_WORDS];
	__u32 simd[T_WORDS];
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, struct t_maps);
	__uint(max_entries, 1);
} tmap SEC(".maps");

__u32 fail_code = 0;
__u32 fail_idx = 0;
__u64 fp_count[16] = {}; /* false positives among the 768 probes, per k (index k & 15) */

#define FAIL(code, idx)                                                     \
	do {                                                                \
		fail_code = (code);                                         \
		fail_idx = (idx);                                           \
		bpf_printk("hash_simd_bit test FAIL code=%d idx=%d", code,  \
			   idx);                                            \
		return 1;                                                   \
	} while (0)

static __always_inline void make_key(struct pkt_5tuple *p, __u32 i)
{
	__u32 x = i * 2654435761U + 0x9e3779b9U;

	x ^= x >> 15;
	x *= 0x85ebca6bU;
	x ^= x >> 13;
	p->src_ip = x;
	p->dst_ip = i ^ 0x0a000002U;
	p->src_port = (__u16)(x >> 7);
	p->dst_port = (__u16)i;
	p->proto = (__u8)(x >> 24);
}

static __always_inline __u32 ref_pos(const struct pkt_5tuple *p, __u32 i)
{
	return xxh32(p, sizeof(*p), seeds[i & 7]) & ((1U << T_SHIFT) - 1);
}

/* ---------- T1 ---------- */
static long t1_cb(__u64 idx, void *ctx)
{
	struct pkt_5tuple p;
	__u32 h[8] = {};

	make_key(&p, (__u32)idx);
	if (bpf_hash_simd_u32x8(&p, h, sizeof(h)) != 0)
		FAIL(10, idx);
#pragma clang loop unroll(full)
	for (__u32 i = 0; i < 8; i++)
		if (h[i] != xxh32(&p, sizeof(p), seeds[i]))
			FAIL(11, (idx << 3) | i);
	return 0;
}

/* ---------- T2 ---------- */
/* bpf_loop's ctx must point to the stack, so the callbacks look the map up */
static long clear_cb(__u64 idx, void *ctx)
{
	__u32 zero = 0, w = (__u32)idx & (T_WORDS - 1);
	struct t_maps *t = bpf_map_lookup_elem(&tmap, &zero);

	if (!t)
		return 1;
	t->ref[w] = 0;
	t->simd[w] = 0;
	return 0;
}

static long cmp_cb(__u64 idx, void *ctx)
{
	__u32 zero = 0, w = (__u32)idx & (T_WORDS - 1);
	struct t_maps *t = bpf_map_lookup_elem(&tmap, &zero);

	if (!t || t->ref[w] != t->simd[w]) {
		fail_code = 21;
		fail_idx = w;
		return 1;
	}
	return 0;
}

static long t2_cb(__u64 idx, void *ctx)
{
	__u32 zero = 0, k = (__u32)idx / T_PER_K + 1, j = (__u32)idx % T_PER_K;
	struct t_maps *t = bpf_map_lookup_elem(&tmap, &zero);
	struct pkt_5tuple p;

	if (!t)
		FAIL(20, idx);
	if (k > 8)
		return 1;

	if (j == 0) {
		bpf_loop(T_WORDS, clear_cb, NULL, 0);
	}

	if (j < T_INS) {
		/* a) insert into both bitmaps */
		__u32 newbits = 0;

		make_key(&p, j);
		for (__u32 i = 0; i < 8; i++) {
			if (i >= k)
				break;
			__u32 pos = ref_pos(&p, i);
			__u32 w = (pos >> 5) & (T_WORDS - 1);
			__u32 m = 1U << (pos & 31);

			newbits += (t->ref[w] & m) == 0;
			t->ref[w] |= m;
		}
		if (bpf_hash_simd_bit_set(&p, t->simd, T_BYTES, k) != newbits)
			FAIL(22, idx);
		if (j == T_INS - 1) {
			fail_code = 0;
			bpf_loop(T_WORDS, cmp_cb, NULL, 0);
			if (fail_code)
				FAIL(21, idx);
		}
		return 0;
	}

	if (j < 2 * T_INS) {
		/* b) inserted keys must be found */
		make_key(&p, j - T_INS);
		if (bpf_hash_simd_bit_test(&p, t->simd, T_BYTES, k) != 1)
			FAIL(23, idx);
		if (bpf_hash_simd_bit_test_scalar(&p, t->simd, T_BYTES, k) != 1)
			FAIL(25, idx);
		return 0;
	}

	/* c) non-inserted keys: same answer as the scalar reference */
	{
		__u32 ref = 1, got;

		make_key(&p, 0x40000000U | j);
		for (__u32 i = 0; i < 8; i++) {
			if (i >= k)
				break;
			__u32 pos = ref_pos(&p, i);

			if (!(t->ref[(pos >> 5) & (T_WORDS - 1)] &
			      (1U << (pos & 31)))) {
				ref = 0;
				break;
			}
		}
		got = bpf_hash_simd_bit_test(&p, t->simd, T_BYTES, k);
		if (got != ref)
			FAIL(24, idx);
		if (bpf_hash_simd_bit_test_scalar(&p, t->simd, T_BYTES, k) != ref)
			FAIL(26, idx);
		if (got && k <= 8)
			fp_count[k & 15] += 1; /* mask: verifier loses the k <= 8 bound */
	}
	return 0;
}

SEC("xdp") int xdp_test_hsb(struct xdp_md *ctx)
{
	LATENCY_START_TIMESTAMP_DEFINE
	__u32 zero = 0;
	struct t_maps *t;
	struct pkt_5tuple p;

	fail_code = 0;
#pragma clang loop unroll(full)
	for (int i = 0; i < 16; i++)
		fp_count[i] = 0; /* bench_xdp's warmup runs the test 10000 times */
	bpf_loop(4096, t1_cb, NULL, 0);
	if (fail_code)
		return XDP_DROP;

	bpf_loop(8 * T_PER_K, t2_cb, NULL, 0);
	if (fail_code)
		return XDP_DROP;

	/* T3 invalid arguments */
	t = bpf_map_lookup_elem(&tmap, &zero);
	if (!t)
		return XDP_DROP;
	make_key(&p, 1);
	if (bpf_hash_simd_bit_set(&p, t->simd, T_BYTES, 0) != HSB_ERR ||
	    bpf_hash_simd_bit_set(&p, t->simd, T_BYTES, 9) != HSB_ERR ||
	    bpf_hash_simd_bit_test(&p, t->simd, 2, 4) != HSB_ERR ||
	    bpf_hash_simd_bit_test(&p, t->simd, 6, 4) != HSB_ERR ||
	    bpf_hash_simd_bit_test_scalar(&p, t->simd, T_BYTES, 9) != HSB_ERR ||
	    bpf_hash_simd_bit_test_scalar(&p, t->simd, 6, 4) != HSB_ERR) {
		fail_code = 30;
		bpf_printk("hash_simd_bit test FAIL code=30");
		return XDP_DROP;
	}

	bpf_printk("hash_simd_bit test PASS; FP/768 k=2:%llu k=4:%llu k=8:%llu",
		   fp_count[2], fp_count[4], fp_count[8]);
	PACKET_COUNT_MAP_UPDATE
	return XDP_PASS;
}
