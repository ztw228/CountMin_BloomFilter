// SPDX-License-Identifier: GPL-2.0
/*
 * cand_position - for the reference tables of the experiment (same member
 * keys, same kick sequence as cuckoo_testrun), count in which candidate
 * position (0..d-1) every stored key sits, and derive the number of XXH32
 * computations of a scalar lazy LOOKUP:
 *   hit  : (position + 1) candidate hashes + 1 signature hash
 *   miss : d candidate hashes + 1 signature hash unless all d are empty
 *          (estimated as d + (1 - (1-load)^d), random-occupancy model)
 *
 * usage: cand_position <d> <lg> <load_permille>   -> CSV line(s) on stdout
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <arpa/inet.h>
#include <linux/types.h>

#define BLOOM_INLINE static inline __attribute__((always_inline))
#include "hash_simd_comp_core.h"
#include "../../nf/bloom_nf_shared.h"
#include "../cuckoo_nf_shared.h"

static __u64 kick_ctr;

static void ins(__u8 *t, __u32 tb, __u32 d, const struct bloom_key *key, __u32 val)
{
	struct bloom_key cur = *key, ev;
	__u32 cur_val = val;

	for (int n = 0; n < CK_MAX_KICKS; n++) {
		__u32 kick = ck_kick(kick_ctr);
		int r = hsc_run(&cur, CK_KEY_LEN, t, tb, d, HSC_OP_INSERT, kick, CK_SLOT_SZ, HSC_MODE_SCALAR);
		struct ck_slot *s = (struct ck_slot *)(t + (size_t)HSC_RET_IDX(r) * CK_SLOT_SZ);

		if (!(r & HSC_RET_VICTIM)) {
			s->val = cur_val;
			return;
		}
		kick_ctr++;
		ev = s->key;
		__u32 ev_val = s->val;
		s->sig = 0;
		hsc_run(&cur, CK_KEY_LEN, t, tb, d, HSC_OP_INSERT, kick, CK_SLOT_SZ, HSC_MODE_SCALAR);
		s->val = cur_val;
		cur = ev;
		cur_val = ev_val;
	}
}

int main(int argc, char **argv)
{
	__u32 d = atoi(argv[1]), lg = atoi(argv[2]), pm = atoi(argv[3]);
	__u32 ns = 1u << lg, tb = ns * CK_SLOT_SZ, n = (__u32)((__u64)ns * pm / 1000);
	__u8 *t = calloc(1, tb);
	struct bloom_key base = { 0 }, k;
	__u64 pos[8] = { 0 }, found = 0;

	base.src_ip = inet_addr("10.0.0.1");
	base.dst_ip = inet_addr("10.0.0.2");
	base.src_port = htons(1234);
	base.dst_port = htons(80);
	base.proto = 17;
	for (__u32 i = 0; i < n; i++) {
		k = base;
		bloom_member_key(&k, i);
		ins(t, tb, d, &k, i);
	}
	for (__u32 i = 0; i < n; i++) {
		k = base;
		bloom_member_key(&k, i);
		for (__u32 j = 0; j < d; j++) {
			__u32 idx = bloom_xxh32(&k, CK_KEY_LEN, hsc_seeds[j]) & (ns - 1);
			struct ck_slot *s = (struct ck_slot *)(t + (size_t)idx * CK_SLOT_SZ);

			if (s->sig && !memcmp(&s->key, &k, CK_KEY_LEN)) {
				pos[j]++;
				found++;
				break;
			}
		}
	}
	double mean_pos = 0, occ = 0;
	for (__u32 j = 0; j < d; j++)
		mean_pos += (double)j * pos[j] / found;
	for (__u32 i = 0; i < ns; i++)
		occ += ((struct ck_slot *)(t + (size_t)i * CK_SLOT_SZ))->sig != 0;
	occ /= ns;
	printf("%u,%u,%u,%u,%llu", d, lg, pm, n, (unsigned long long)found);
	for (__u32 j = 0; j < 7; j++)
		printf(",%.4f", j < d ? (double)pos[j] / found : 0.0);
	printf(",%.3f,%.3f\n", mean_pos + 2, d + 1 - pow(1 - occ, d));
	return 0;
}
