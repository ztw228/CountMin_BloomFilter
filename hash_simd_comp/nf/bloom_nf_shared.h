/* SPDX-License-Identifier: GPL-2.0 */
/*
 * bloom_nf_shared.h - shared between the BPF NF (bloom_nf.bpf.c) and the
 * user-space runner (bloom_testrun.c): key layout, synthetic key streams and
 * the control/statistics block that lives in the program's .bss.
 *
 * Include after the type definitions (__u8/__u16/__u32/__u64) and
 * bloom_hash_scalar.h.
 */
#ifndef BLOOM_NF_SHARED_H
#define BLOOM_NF_SHARED_H

/*
 * Packet 5-tuple as raw header bytes (network byte order, no conversion).
 * Only the first BLOOM_KEY_LEN = 13 bytes are hashed; the struct is padded
 * and 4-byte aligned so the eBPF hash can use aligned 32-bit loads.
 */
struct bloom_key {
	__u32 src_ip;
	__u32 dst_ip;
	__u16 src_port;
	__u16 dst_port;
	__u8 proto;
	__u8 pad[3];
} __attribute__((aligned(4)));

#define BLOOM_KEY_LEN 13

/* XORed into dst_ip of "fresh" keys: disjoint from the member keys */
#define BLOOM_FRESH_SALT 0xA5A5A5A5u

/*
 * Synthetic key streams (mode BLOOM_MODE_SYNTH). BPF_PROG_TEST_RUN repeats
 * the same packet, so the NF derives a different key per packet from the
 * packet's 5-tuple and a counter:
 *   member key  i : src_ip ^= i                         (i < n_members)
 *   fresh key   c : src_ip ^= c, dst_ip ^= FRESH_SALT   (never inserted)
 */
BLOOM_INLINE void bloom_member_key(struct bloom_key *k, __u32 i)
{
	k->src_ip ^= i;
}

BLOOM_INLINE void bloom_fresh_key(struct bloom_key *k, __u32 c)
{
	k->src_ip ^= c;
	k->dst_ip ^= BLOOM_FRESH_SALT;
}

/*
 * 10-bit pseudo-random value of the packet counter (golden-ratio
 * multiplicative hash): packet c is an insert iff bloom_scramble10(c) <
 * set_thresh, so set_thresh = 0 / 512 / 1024 gives 0% / 50% / 100% inserts
 * without a periodic pattern the branch predictor could learn.
 */
BLOOM_INLINE __u32 bloom_scramble10(__u64 c)
{
	return ((__u32)c * 2654435761u) >> 22;
}

#define BLOOM_MODE_PACKET 0 /* key = packet 5-tuple, op = fixed_op       */
#define BLOOM_MODE_SYNTH 1  /* key/op derived from counters (benchmarks) */

struct bloom_state {
	/* configuration, written by user space */
	__u32 mode;
	__u32 fixed_op;      /* BLOOM_MODE_PACKET: BLOOM_OP_TEST / BLOOM_OP_SET  */
	__u32 set_thresh;    /* BLOOM_MODE_SYNTH: insert share, 0..1024          */
	__u32 query_members; /* BLOOM_MODE_SYNTH: TEST member keys (1) or fresh (0) */
	__u32 n_members;     /* size of the member pool                          */
	__u32 _pad;
	/* state and statistics, written by the NF */
	__u64 ctr;      /* packets seen in SYNTH mode (fresh-key index)    */
	__u64 pool_ctr; /* next member index, wraps at n_members           */
	__u64 tests;
	__u64 hits;     /* TEST results == 1 (positives)                   */
	__u64 sets;
	__u64 set_present; /* SET results == 1 (key was already present)  */
	__u64 errors;   /* negative return from the Bloom operation        */
};

#endif /* BLOOM_NF_SHARED_H */
