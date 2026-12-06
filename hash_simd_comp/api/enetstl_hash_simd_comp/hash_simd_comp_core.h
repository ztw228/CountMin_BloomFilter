/* SPDX-License-Identifier: GPL-2.0 */
/*
 * hash_simd_comp_core.h - shared logic of the hash_simd_comp API
 * ("compute d hashes with SIMD, then compare the key against the d
 * candidate slots in parallel": the probe step of a d-ary cuckoo hash).
 *
 * Used by:
 *   module.c                        kfuncs bpf_hash_simd_comp[_scalar|_noguard]
 *   ../eNetSTL/module.c             kfunc bpf_hash_simd_comp (integration)
 *   test/test_hash_simd_comp.c      user space: scalar vs AVX2 vs reference
 *
 * Layout, hash family, argument packing and return values:
 * hash_simd_comp_defs.h.
 *
 * Modes (identical results, checked by the unit test):
 *   SCALAR  lazy: hash i, read slot i, stop at the first full-key match
 *           (LOOKUP); the signature hash is computed only when a non-empty
 *           candidate is met.
 *   SIMD    one AVX2 batch computes all d candidate hashes + the signature;
 *           an AVX2 gather loads the d slot signatures, one compare finds
 *           the matching and the empty candidates (two bitmasks). Only the
 *           signature matches are confirmed with a full-key memcmp, after
 *           kernel_fpu_end().
 *   SIMD_NOGUARD  same without kernel_fpu_begin/end (UNSAFE, bench only).
 */
#ifndef HASH_SIMD_COMP_CORE_H
#define HASH_SIMD_COMP_CORE_H

#include "../enetstl_hash_simd_bit/bloom_hash_scalar.h"
#include "hash_simd_comp_defs.h"

#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/compiler.h>
#include <linux/string.h>
#include <asm/barrier.h>
#include <asm/fpu/api.h>
#include <asm/simd.h>
#define HSC_SIMD_USABLE() may_use_simd()
#define HSC_FPU_BEGIN() kernel_fpu_begin()
#define HSC_FPU_END() kernel_fpu_end()
#define HSC_WMB() smp_wmb()
#else
#include <errno.h>
#include <string.h>
#ifndef likely
#define likely(x) __builtin_expect(!!(x), 1)
#define unlikely(x) __builtin_expect(!!(x), 0)
#endif
#define HSC_SIMD_USABLE() 1
#define HSC_FPU_BEGIN() do { } while (0)
#define HSC_FPU_END() do { } while (0)
#define HSC_WMB() __asm__ __volatile__("" ::: "memory")
#endif

enum hsc_mode {
	HSC_MODE_SCALAR = 0,
	HSC_MODE_SIMD = 1,
	HSC_MODE_SIMD_NOGUARD = 2,
};

/* Output of the AVX2 probe (hsc_avx2.c). Lanes >= d are not valid. */
struct hsc_probe {
	__u32 idx[8];  /* candidate slot index of lane i                   */
	__u32 sig;     /* signature of the key (never 0)                    */
	__u32 match;   /* bit i: lane i < d and slot sig == key sig         */
	__u32 empty;   /* bit i: lane i < d and slot sig == 0               */
};

/* Defined in hsc_avx2.c (the only file of this API built with -mavx2). */
void hsc_probe_avx2(const void *key, __u32 len, const void *table,
		    __u32 idx_mask, __u32 slot_sz, __u32 d,
		    struct hsc_probe *out);

static inline __attribute__((always_inline)) int
hsc_check_args(__u32 key_len, __u32 table_bytes, __u32 d, __u32 op,
	       __u32 slot_sz)
{
	__u32 nslots;

	if (unlikely(d == 0 || d > HSC_MAX_D || op > HSC_OP_INSERT))
		return -EINVAL;
	if (unlikely(key_len == 0 || slot_sz < HSC_KEY_OFF + key_len ||
		     (slot_sz & 3)))
		return -EINVAL;
	if (unlikely(table_bytes == 0 || table_bytes > HSC_MAX_TABLE_BYTES ||
		     table_bytes % slot_sz))
		return -EINVAL;
	nslots = table_bytes / slot_sz;
	if (unlikely(nslots & (nslots - 1)))
		return -EINVAL;
	return 0;
}

static inline __attribute__((always_inline)) __u32
hsc_slot_sig(const __u8 *slot)
{
	return *(const volatile __u32 *)(slot + HSC_SIG_OFF);
}

static inline __attribute__((always_inline)) int
hsc_key_eq(const __u8 *slot, const void *key, __u32 len)
{
	return memcmp(slot + HSC_KEY_OFF, key, len) == 0;
}

/* Claim an empty slot: key first, then the signature that publishes it. */
static inline __attribute__((always_inline)) void
hsc_claim(__u8 *slot, const void *key, __u32 len, __u32 sig)
{
	memcpy(slot + HSC_KEY_OFF, key, len);
	HSC_WMB();
	*(volatile __u32 *)(slot + HSC_SIG_OFF) = sig;
}

static inline __attribute__((always_inline)) int
hsc_run_scalar(const void *key, __u32 len, __u8 *tbl, __u32 mask,
	       __u32 slot_sz, __u32 d, __u32 op, __u32 kick)
{
	__u32 cand[HSC_MAX_D];
	__u32 sig = 0, i;
	int first_empty = -1;

	for (i = 0; i < d; i++) {
		__u32 idx = bloom_xxh32(key, len, hsc_seeds[i]) & mask;
		__u8 *slot = tbl + (__u64)idx * slot_sz;
		__u32 s = hsc_slot_sig(slot);

		cand[i] = idx;
		if (s == HSC_EMPTY_SIG) {
			if (first_empty < 0)
				first_empty = (int)i;
			continue;
		}
		if (!sig) /* lazily: only once a non-empty candidate is seen */
			sig = hsc_sig_of(bloom_xxh32(key, len,
						     hsc_seeds[HSC_SIG_LANE]));
		if (s == sig && hsc_key_eq(slot, key, len))
			return (int)idx;
	}

	if (op == HSC_OP_LOOKUP)
		return -ENOENT;
	if (first_empty >= 0) {
		__u32 idx = cand[first_empty];

		if (!sig)
			sig = hsc_sig_of(bloom_xxh32(key, len,
						     hsc_seeds[HSC_SIG_LANE]));
		hsc_claim(tbl + (__u64)idx * slot_sz, key, len, sig);
		return (int)idx | HSC_RET_NEW;
	}
	return (int)cand[kick % d] | HSC_RET_VICTIM;
}

static inline __attribute__((always_inline)) int
hsc_finish(const struct hsc_probe *pr, const void *key, __u32 len, __u8 *tbl,
	   __u32 slot_sz, __u32 d, __u32 op, __u32 kick)
{
	__u32 m = pr->match;

	/* signature hits, in hash order; confirm with the full key */
	while (m) {
		__u32 i = (__u32)__builtin_ctz(m);
		__u32 idx = pr->idx[i];

		m &= m - 1;
		if (hsc_key_eq(tbl + (__u64)idx * slot_sz, key, len))
			return (int)idx;
	}

	if (op == HSC_OP_LOOKUP)
		return -ENOENT;
	if (pr->empty) {
		__u32 idx = pr->idx[__builtin_ctz(pr->empty)];

		hsc_claim(tbl + (__u64)idx * slot_sz, key, len, pr->sig);
		return (int)idx | HSC_RET_NEW;
	}
	return (int)pr->idx[kick % d] | HSC_RET_VICTIM;
}

static inline __attribute__((always_inline)) int
hsc_run(const void *key, __u32 len, void *table, __u32 table_bytes, __u32 d,
	__u32 op, __u32 kick, __u32 slot_sz, enum hsc_mode mode)
{
	struct hsc_probe pr;
	__u8 *tbl = (__u8 *)table;
	__u32 mask;
	int ret;

	ret = hsc_check_args(len, table_bytes, d, op, slot_sz);
	if (ret)
		return ret;
	mask = table_bytes / slot_sz - 1;

	if (mode == HSC_MODE_SIMD_NOGUARD) {
		hsc_probe_avx2(key, len, tbl, mask, slot_sz, d, &pr);
	} else if (mode == HSC_MODE_SIMD && likely(HSC_SIMD_USABLE())) {
		HSC_FPU_BEGIN();
		hsc_probe_avx2(key, len, tbl, mask, slot_sz, d, &pr);
		HSC_FPU_END();
	} else {
		/* SCALAR, or FPU not usable (hard IRQ / NMI) */
		return hsc_run_scalar(key, len, tbl, mask, slot_sz, d, op,
				      kick);
	}
	return hsc_finish(&pr, key, len, tbl, slot_sz, d, op, kick);
}

/* Entry point of the kfuncs: decode the packed 5th argument. */
static inline __attribute__((always_inline)) int
hsc_run_packed(const void *key, __u32 len, void *table, __u32 table_bytes,
	       __u32 arg, enum hsc_mode mode)
{
	return hsc_run(key, len, table, table_bytes, HSC_ARG_D(arg),
		       HSC_ARG_OP(arg), HSC_ARG_KICK(arg), HSC_ARG_SLOT(arg),
		       mode);
}

#endif /* HASH_SIMD_COMP_CORE_H */
