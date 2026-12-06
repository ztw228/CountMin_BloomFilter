/* SPDX-License-Identifier: GPL-2.0 */
/*
 * cuckoo_nf_shared.h - shared between the d-ary cuckoo NF (cuckoo_nf.bpf.c)
 * and its runner (cuckoo_testrun.c): slot layout, kick sequence and the
 * control/statistics block in the program's .bss.
 *
 * Include after bloom_hash_scalar.h, hash_simd_comp_defs.h and
 * ../nf/bloom_nf_shared.h (struct bloom_key, member / fresh key streams).
 */
#ifndef CUCKOO_NF_SHARED_H
#define CUCKOO_NF_SHARED_H

/*
 * 24-byte slot, the layout hash_simd_comp expects:
 *   sig (0 = empty) | 13 key bytes + 3 pad | value
 * The pad bytes are never written (by anyone), so they stay 0.
 */
struct ck_slot {
	__u32 sig;
	struct bloom_key key; /* 16 bytes, 13 used */
	__u32 val;
};

#define CK_SLOT_SZ 24
#define CK_KEY_LEN BLOOM_KEY_LEN /* 13 */
#define CK_MAX_KICKS 128

/*
 * Kick choice of the n-th eviction step: deterministic (a counter in .bss),
 * so the user-space reference reproduces the walk exactly.
 */
static inline __attribute__((always_inline)) __u32 ck_kick(__u64 c)
{
	return ((__u32)c * 2654435761u) >> 24;
}

#define CK_MODE_INSERT 0 /* insert member next_member(), value = its index   */
#define CK_MODE_LOOKUP 1 /* look up member (query_members) or fresh key      */

struct ck_state {
	/* configuration, written by user space */
	__u32 mode;
	__u32 query_members;
	__u32 n_members;
	__u32 _pad;
	/* state and statistics, written by the NF */
	__u64 ctr;       /* packets seen (fresh-key index)                  */
	__u64 pool_ctr;  /* next member index, wraps at n_members           */
	__u64 kick_ctr;  /* eviction steps so far (kick sequence)           */
	__u64 inserts;
	__u64 new_slots; /* INSERT returned NEW on the first try            */
	__u64 kicks;     /* evictions                                        */
	__u64 dropped;   /* walks that gave up (one key lost each)           */
	__u64 lookups;
	__u64 hits;
	__u64 bad_val;   /* member found with a wrong value                  */
	__u64 errors;    /* negative return / broken API contract            */
};

#endif /* CUCKOO_NF_SHARED_H */
