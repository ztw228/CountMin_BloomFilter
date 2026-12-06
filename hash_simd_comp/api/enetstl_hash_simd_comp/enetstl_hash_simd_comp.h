/* SPDX-License-Identifier: GPL-2.0 */
/*
 * enetstl_hash_simd_comp.h - BPF-side declarations of the hash_simd_comp
 * kfuncs. Include after vmlinux.h, <bpf/bpf_helpers.h>,
 * bloom_hash_scalar.h and hash_simd_comp_defs.h.
 *
 * d-ary cuckoo table in a map value (13-byte 5-tuple key, u32 value):
 *
 *   struct slot { __u32 sig; __u8 key[13]; __u8 pad[3]; __u32 val; };  // 24 B
 *   struct table { struct slot s[1 << 16]; };
 *
 *   int r = bpf_hash_simd_comp(&k, 13, t, sizeof(*t),
 *                              HSC_ARG(4, HSC_OP_LOOKUP, 0, sizeof(struct slot)));
 *   if (r >= 0) val = t->s[r & 0xffff].val;     // mask for the verifier
 *
 * Insert (cuckoo walk, bounded):
 *   for (n = 0; n < MAX_KICKS; n++) {
 *       r = bpf_hash_simd_comp(key, 13, t, sizeof(*t),
 *                              HSC_ARG(4, HSC_OP_INSERT, rnd, sizeof(struct slot)));
 *       if (r < 0) break;                            // -EINVAL
 *       if (!(r & HSC_RET_VICTIM)) { t->s[idx].val = v; break; }  // found / NEW
 *       copy t->s[idx] to a stack temp, set t->s[idx].sig = 0,
 *       insert the new key again (it lands in idx), write its value,
 *       then continue the loop with the evicted key/value.
 *   }
 */
#ifndef ENETSTL_HASH_SIMD_COMP_H
#define ENETSTL_HASH_SIMD_COMP_H

extern int bpf_hash_simd_comp(const void *key, __u32 key__sz, void *table,
			      __u32 table__sz, __u32 arg) __ksym;

/* Only present when the module is loaded with expose_bench=1. */
extern int bpf_hash_simd_comp_scalar(const void *key, __u32 key__sz,
				     void *table, __u32 table__sz,
				     __u32 arg) __ksym __weak;
extern int bpf_hash_simd_comp_noguard(const void *key, __u32 key__sz,
				      void *table, __u32 table__sz,
				      __u32 arg) __ksym __weak;

#endif /* ENETSTL_HASH_SIMD_COMP_H */
