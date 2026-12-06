/* SPDX-License-Identifier: GPL-2.0 */
/*
 * hash_simd_comp_defs.h - table layout, argument packing and hash family of
 * the hash_simd_comp API (d-ary cuckoo hash lookup / insert probe).
 *
 * Plain __u32 code only: included by the eBPF reference implementation
 * (clang -target bpf, vmlinux.h), the kernel module and the user-space tests.
 * Needs bloom_hash_scalar.h (XXH32) to be included first.
 *
 * ---------------------------------------------------------------------------
 * Table: an array of N = 2^n slots of slot_sz bytes each (one BPF map value):
 *
 *   offset 0          __u32 sig    signature of the stored key, 0 = empty slot
 *   offset 4          key bytes    key__sz bytes, compared with memcmp
 *   offset 4+key__sz  (caller's)   value / padding, never read or written by
 *                                  the API
 *
 * Hashes of a key (all XXH32 over the key bytes):
 *   cand_i = XXH32(key, hsc_seeds[i]) & (N - 1),   i = 0 .. d-1   (d <= 7)
 *   sig    = XXH32(key, hsc_seeds[7]), and 1 if that is 0 (0 marks "empty")
 *
 * The signature is a function of the key only (not of the slot), so a key
 * can sit in any of its d candidates and still be recognised. The 8 hashes
 * fill exactly one 8-lane AVX2 batch: lanes 0..d-1 = candidates, lane 7 =
 * signature. That is why d is limited to 7.
 *
 * Seeds: splitmix64 outputs (upper 32 bits) of a fixed start value, so they
 * are unrelated to each other (bloom_seeds[] differ only in a few low bits;
 * see the Bloom report, §64 MiB FPR deviation).
 * ---------------------------------------------------------------------------
 */
#ifndef HASH_SIMD_COMP_DEFS_H
#define HASH_SIMD_COMP_DEFS_H

#define HSC_MAX_D 7
#define HSC_SIG_LANE 7

#define HSC_OP_LOOKUP 0u /* find the key                                   */
#define HSC_OP_INSERT 1u /* find the key, else claim an empty candidate     */

/*
 * The 5th kfunc argument (BPF calls have only R1-R5):
 *   bits  0- 3  d        number of hash functions / candidates, 1..7
 *   bits  4- 7  op       HSC_OP_LOOKUP or HSC_OP_INSERT
 *   bits  8-15  kick     INSERT only: which candidate (kick % d) to name as
 *                        the victim when all d candidates are occupied
 *   bits 16-31  slot_sz  slot size in bytes: multiple of 4, >= 4 + key__sz
 */
#define HSC_ARG(d, op, kick, slot_sz)                                  \
	((__u32)(d) | ((__u32)(op) << 4) | (((__u32)(kick) & 0xffu) << 8) | \
	 ((__u32)(slot_sz) << 16))
#define HSC_ARG_D(x) ((x) & 0xfu)
#define HSC_ARG_OP(x) (((x) >> 4) & 0xfu)
#define HSC_ARG_KICK(x) (((x) >> 8) & 0xffu)
#define HSC_ARG_SLOT(x) ((x) >> 16)

/*
 * Return value (int):
 *   < 0                       -ENOENT  LOOKUP: key not in any candidate
 *                             -EINVAL  bad arguments (table untouched)
 *   idx                       key found in slot idx (LOOKUP and INSERT)
 *   idx | HSC_RET_NEW         INSERT: key was absent; the API wrote sig + key
 *                             into the empty slot idx (first empty candidate
 *                             in hash order). The caller writes the value.
 *   idx | HSC_RET_VICTIM      INSERT: key absent and all d candidates full;
 *                             nothing written. idx = candidate (kick % d):
 *                             the caller moves that entry out (copy it, set
 *                             its sig to 0), calls INSERT again for the new
 *                             key (it lands in idx), then re-inserts the
 *                             evicted key with another kick (cuckoo walk).
 * idx < 2^28 always (table <= 2^30 bytes, slot >= 8 bytes).
 */
#define HSC_RET_NEW (1 << 28)
#define HSC_RET_VICTIM (1 << 29)
#define HSC_RET_IDX(r) ((__u32)(r) & ((1u << 28) - 1))

#define HSC_MAX_TABLE_BYTES (1u << 30)
#define HSC_SIG_OFF 0
#define HSC_KEY_OFF 4
#define HSC_EMPTY_SIG 0u

static const __u32 hsc_seeds[8] = {
	0x83f1bab1, 0x1f5586f5, 0x3f33f873, 0xb3e6b4f8,
	0x96f118e1, 0x076cf574, 0x13f236d3, 0xaa6c487a, /* [7] = signature */
};

/* Signature of a key from its lane-7 hash: never 0 (0 = empty). */
static inline __attribute__((always_inline)) __u32 hsc_sig_of(__u32 h)
{
	return h + (h == 0);
}

#endif /* HASH_SIMD_COMP_DEFS_H */
