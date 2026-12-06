// SPDX-License-Identifier: GPL-2.0
/*
 * cuckoo_nf.bpf.c - d-ary cuckoo hash table NF (XDP): 5-tuple -> u32 value.
 * One source for all implementations; one object per (VARIANT, D, LG).
 *
 *   VARIANT 0  ebpf     pure eBPF probe: scalar XXH32 hash by hash, compare
 *                       slot by slot (same lazy logic as the kernel scalar)
 *   VARIANT 1  kern     kfunc bpf_hash_simd_comp_scalar: the same scalar
 *                       logic compiled as native kernel C
 *   VARIANT 2  enetstl  kfunc bpf_hash_simd_comp (AVX2 hash + gather +
 *                       parallel compare, FPU-guarded)
 *   VARIANT 3  noguard  kfunc bpf_hash_simd_comp_noguard (UNSAFE, bench)
 *   VARIANT 4  noop     everything except the probe (fixed cost)
 *
 *   D   number of hash functions / candidate slots (1..7)
 *   LG  log2 of the number of 24-byte slots
 *
 * Every variant implements exactly the hash_simd_comp contract
 * (src/LKMs/enetstl_hash_simd_comp/hash_simd_comp_defs.h): same hash
 * family and seeds, same signature, same candidate order, same victim
 * choice. The runner checks that all variants build byte-identical tables.
 *
 * Insert = cuckoo walk (bpf_loop, at most CK_MAX_KICKS evictions).
 * Lookup = one probe. Return: XDP_PASS on hit, XDP_DROP on miss,
 * XDP_ABORTED on error.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define BLOOM_ALIGNED_READ /* keys are 4-byte aligned */
#define BLOOM_INLINE static __always_inline
#include "bloom_hash_scalar.h"
#include "hash_simd_comp_defs.h"
#include "enetstl_hash_simd_comp.h"
#include "../../nf/bloom_nf_shared.h"
#include "../cuckoo_nf_shared.h"

#ifndef VARIANT
#error "define VARIANT"
#endif
#ifndef D
#error "define D"
#endif
#ifndef LG
#error "define LG"
#endif

#define ENOENT 2
#define ETH_P_IP 0x0800
#define N_SLOTS (1u << LG)
#define N_MASK (N_SLOTS - 1)

_Static_assert(D >= 1 && D <= HSC_MAX_D, "1 <= D <= 7");
_Static_assert(sizeof(struct ck_slot) == CK_SLOT_SZ, "slot layout");

char _license[] SEC("license") = "GPL";

struct ck_table {
	struct ck_slot s[N_SLOTS];
};

/* ARRAY (shared by all CPUs), mmapable; shared by all variants (reuse_fd) */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(map_flags, BPF_F_MMAPABLE);
	__type(key, __u32);
	__type(value, struct ck_table);
	__uint(max_entries, 1);
} ck_table SEC(".maps");

struct ck_state st;

#if VARIANT == 0
static __always_inline int key_eq(const struct bloom_key *a,
				  const struct bloom_key *b)
{
	return a->src_ip == b->src_ip && a->dst_ip == b->dst_ip &&
	       a->src_port == b->src_port && a->dst_port == b->dst_port &&
	       a->proto == b->proto;
}

static __always_inline int ebpf_comp(const struct bloom_key *k,
				     struct ck_table *t, __u32 op, __u32 kick)
{
	__u32 cand[D];
	__u32 sig = 0;
	int fe = -1;

#pragma unroll
	for (int i = 0; i < D; i++) {
		__u32 idx = bloom_xxh32(k, CK_KEY_LEN, hsc_seeds[i]) & N_MASK;
		struct ck_slot *s = &t->s[idx];
		__u32 ss = s->sig;

		cand[i] = idx;
		if (ss == HSC_EMPTY_SIG) {
			if (fe < 0)
				fe = i;
			continue;
		}
		if (!sig)
			sig = hsc_sig_of(bloom_xxh32(k, CK_KEY_LEN,
						     hsc_seeds[HSC_SIG_LANE]));
		if (ss == sig && key_eq(&s->key, k))
			return (int)idx;
	}
	if (op == HSC_OP_LOOKUP)
		return -ENOENT;
	if (fe >= 0 && fe < D) {
		__u32 idx = cand[fe] & N_MASK;
		struct ck_slot *s = &t->s[idx];

		if (!sig)
			sig = hsc_sig_of(bloom_xxh32(k, CK_KEY_LEN,
						     hsc_seeds[HSC_SIG_LANE]));
		s->key.src_ip = k->src_ip;
		s->key.dst_ip = k->dst_ip;
		s->key.src_port = k->src_port;
		s->key.dst_port = k->dst_port;
		s->key.proto = k->proto;
		s->sig = sig;
		return (int)idx | HSC_RET_NEW;
	}
	return (int)cand[kick % D] | HSC_RET_VICTIM;
}
#define COMP(k, t, op, kick) ebpf_comp(k, t, op, kick)
#elif VARIANT >= 1 && VARIANT <= 3
#if VARIANT == 1
#define COMP_FN bpf_hash_simd_comp_scalar
#elif VARIANT == 2
#define COMP_FN bpf_hash_simd_comp
#else
#define COMP_FN bpf_hash_simd_comp_noguard
#endif
#define COMP(k, t, op, kick)                                      \
	COMP_FN(k, CK_KEY_LEN, t, sizeof(struct ck_table),        \
		HSC_ARG(D, op, kick, CK_SLOT_SZ))
#elif VARIANT == 4
#define COMP(k, t, op, kick) ((void)(k), (void)(t), (void)(kick), -ENOENT)
#else
#error "unknown VARIANT"
#endif

static __always_inline __u32 next_member(void)
{
	__u64 i = st.pool_ctr;
	__u64 nx = i + 1;

	st.pool_ctr = nx >= st.n_members ? 0 : nx;
	return (__u32)i;
}

struct walk_ctx {
	struct bloom_key cur;
	__u32 cur_val;
	int status; /* 0 running, 1 placed, -1 error */
};

/* one step of the cuckoo walk (callback of bpf_loop) */
static long walk_step(__u64 n, void *arg)
{
	struct walk_ctx *w = arg;
	struct bloom_key ev;
	struct ck_table *t;
	__u32 zero = 0, idx, kick, ev_val;
	int r;

	t = bpf_map_lookup_elem(&ck_table, &zero);
	if (!t) {
		w->status = -1;
		return 1;
	}
	kick = ck_kick(st.kick_ctr);
	r = COMP(&w->cur, t, HSC_OP_INSERT, kick);
	if (r < 0) {
		w->status = -1;
		return 1;
	}
	idx = HSC_RET_IDX(r) & N_MASK;
	if (!(r & HSC_RET_VICTIM)) {
		t->s[idx].val = w->cur_val; /* NEW slot, or update in place */
		if (n == 0 && (r & HSC_RET_NEW))
			st.new_slots++;
		w->status = 1;
		return 1;
	}
	/* all D candidates full: evict the victim, take its slot */
	st.kick_ctr++;
	st.kicks++;
	ev = t->s[idx].key;
	ev_val = t->s[idx].val;
	t->s[idx].sig = HSC_EMPTY_SIG;
	r = COMP(&w->cur, t, HSC_OP_INSERT, kick);
	if (r != (int)(idx | HSC_RET_NEW)) {
		w->status = -1;
		return 1;
	}
	t->s[idx].val = w->cur_val;
	w->cur = ev;
	w->cur_val = ev_val;
	return 0;
}

SEC("xdp")
int xdp_cuckoo(struct xdp_md *ctx)
{
	void *data_end = (void *)(long)ctx->data_end;
	void *data = (void *)(long)ctx->data;
	struct ethhdr *eth = data;
	struct iphdr *ip;
	__be16 *ports;
	struct bloom_key key = {};
	struct ck_table *t;
	__u32 zero = 0, member = 0;
	int r;

	if ((void *)(eth + 1) > data_end)
		return XDP_ABORTED;
	if (eth->h_proto != bpf_htons(ETH_P_IP))
		return XDP_PASS;
	ip = (void *)(eth + 1);
	if ((void *)(ip + 1) > data_end || ip->ihl != 5)
		return XDP_PASS;
	if (ip->protocol != IPPROTO_UDP && ip->protocol != IPPROTO_TCP)
		return XDP_PASS;
	ports = (void *)(ip + 1);
	if ((void *)(ports + 2) > data_end)
		return XDP_ABORTED;

	key.src_ip = ip->saddr;
	key.dst_ip = ip->daddr;
	key.src_port = ports[0];
	key.dst_port = ports[1];
	key.proto = ip->protocol;

	if (st.mode == CK_MODE_INSERT) {
		struct walk_ctx w = {};

		member = next_member();
		bloom_member_key(&key, member);
		w.cur = key;
		w.cur_val = member;
		st.inserts++;
		bpf_loop(CK_MAX_KICKS, walk_step, &w, 0);
		if (w.status < 0) {
			st.errors++;
			return XDP_ABORTED;
		}
		if (w.status == 0)
			st.dropped++;
		return XDP_PASS;
	}

	/* CK_MODE_LOOKUP */
	if (st.query_members) {
		member = next_member();
		bloom_member_key(&key, member);
	} else {
		bloom_fresh_key(&key, (__u32)st.ctr);
	}
	st.ctr++;

	t = bpf_map_lookup_elem(&ck_table, &zero);
	if (!t)
		return XDP_ABORTED;

	r = COMP(&key, t, HSC_OP_LOOKUP, 0);
	st.lookups++;
	if (r >= 0) {
		st.hits++;
		if (st.query_members && t->s[r & N_MASK].val != member)
			st.bad_val++;
		return XDP_PASS;
	}
	if (r != -ENOENT) {
		st.errors++;
		return XDP_ABORTED;
	}
	return XDP_DROP;
}
