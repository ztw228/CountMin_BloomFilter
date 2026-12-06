// SPDX-License-Identifier: GPL-2.0
/*
 * test_hash_simd_comp - user-space unit test of hash_simd_comp.
 *
 * Three implementations must agree on every return value and on the final
 * table bytes:
 *   SCALAR  hsc_run(..., HSC_MODE_SCALAR)      (lazy scalar path)
 *   SIMD    hsc_run(..., HSC_MODE_SIMD)        (AVX2 hash + gather + compare)
 *   REF     ref_run() below: a deliberately naive model written from the
 *           spec in hash_simd_comp_defs.h (computes everything, no laziness)
 *
 *   T1  seeds distinct; AVX2 lanes == scalar XXH32 (idx and sig), len 1..80
 *   T2  random LOOKUP/INSERT/cuckoo-walk sequences, d 1..7, several key
 *       lengths, slot sizes and table sizes: SCALAR == SIMD == REF
 *   T3  cuckoo table built by walks: every stored key found with its value,
 *       no fresh key found (signature collisions resolved by full compare)
 *   T4  forced signature collisions: same sig, different key -> not found
 *   T5  invalid arguments -> -EINVAL, table untouched
 *   T6  achievable load factor of a random-walk d-ary cuckoo (2^16 slots)
 *       vs the known thresholds (d=2: 0.5, d=3: 0.918, d=4: 0.977)
 *
 *   --bench  lookup hit / miss ns per call, scalar vs AVX2, d = 1..7
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <linux/types.h>

#include "hash_simd_comp_core.h"

static unsigned long checks, failures;

#define CHECK(cond, ...)                                              \
	do {                                                          \
		checks++;                                             \
		if (!(cond)) {                                        \
			if (failures++ < 20) {                        \
				printf("FAIL %s:%d: ", __func__, __LINE__); \
				printf(__VA_ARGS__);                  \
				printf("\n");                         \
			}                                             \
		}                                                     \
	} while (0)

static uint64_t rs = 0x9E3779B97F4A7C15ull;
static uint64_t rnd(void)
{
	rs ^= rs >> 12;
	rs ^= rs << 25;
	rs ^= rs >> 27;
	return rs * 2685821657736338717ull;
}

/* ---------------- naive reference model -------------------------------- */
static int ref_run(const void *key, __u32 len, void *table, __u32 tbytes,
		   __u32 arg)
{
	__u32 d = HSC_ARG_D(arg), op = HSC_ARG_OP(arg), kick = HSC_ARG_KICK(arg);
	__u32 ssz = HSC_ARG_SLOT(arg), n, cand[8], sig, i, s;
	__u8 *t = table;

	if (d < 1 || d > 7 || op > 1 || len < 1 || ssz < 4 + len || ssz % 4 ||
	    tbytes == 0 || tbytes > (1u << 30) || tbytes % ssz)
		return -EINVAL;
	n = tbytes / ssz;
	if (n & (n - 1))
		return -EINVAL;
	for (i = 0; i < d; i++)
		cand[i] = bloom_xxh32(key, len, hsc_seeds[i]) % n;
	sig = bloom_xxh32(key, len, hsc_seeds[7]);
	if (sig == 0)
		sig = 1;
	for (i = 0; i < d; i++) {
		memcpy(&s, t + (size_t)cand[i] * ssz, 4);
		if (s == sig && !memcmp(t + (size_t)cand[i] * ssz + 4, key, len))
			return (int)cand[i];
	}
	if (op == HSC_OP_LOOKUP)
		return -ENOENT;
	for (i = 0; i < d; i++) {
		memcpy(&s, t + (size_t)cand[i] * ssz, 4);
		if (s == 0) {
			memcpy(t + (size_t)cand[i] * ssz + 4, key, len);
			memcpy(t + (size_t)cand[i] * ssz, &sig, 4);
			return (int)cand[i] | HSC_RET_NEW;
		}
	}
	return (int)cand[kick % d] | HSC_RET_VICTIM;
}

static int scalar_run(const void *k, __u32 l, void *t, __u32 tb, __u32 a)
{
	return hsc_run_packed(k, l, t, tb, a, HSC_MODE_SCALAR);
}

static int simd_run(const void *k, __u32 l, void *t, __u32 tb, __u32 a)
{
	return hsc_run_packed(k, l, t, tb, a, HSC_MODE_SIMD);
}

typedef int (*run_fn)(const void *, __u32, void *, __u32, __u32);
static const run_fn impls[3] = { ref_run, scalar_run, simd_run };
static const char *const impl_name[3] = { "ref", "scalar", "simd" };

/* value lives in the last 4 bytes of a slot */
static void set_val(__u8 *t, __u32 ssz, __u32 idx, __u32 v)
{
	memcpy(t + (size_t)idx * ssz + ssz - 4, &v, 4);
}

static __u32 get_val(const __u8 *t, __u32 ssz, __u32 idx)
{
	__u32 v;

	memcpy(&v, t + (size_t)idx * ssz + ssz - 4, 4);
	return v;
}

/*
 * Insert with a bounded cuckoo walk. kicks[] supplies the kick choices so
 * that all implementations make the same choices. Returns 0 on success,
 * 1 if the walk gave up (the last evicted key is dropped), <0 on error.
 * trace[] records every API return value (for cross-checking).
 */
static int insert_walk(run_fn f, __u8 *t, __u32 tb, __u32 d, __u32 ssz,
		       const __u8 *key, __u32 len, __u32 val, const __u8 *kicks,
		       int max_kicks, int *trace, int *ntrace)
{
	__u8 cur[96], tmp[96];
	__u32 cur_val = val;
	int n, r, r2;

	memcpy(cur, key, len);
	for (n = 0; n < max_kicks; n++) {
		r = f(cur, len, t, tb, HSC_ARG(d, HSC_OP_INSERT, kicks[n], ssz));
		trace[(*ntrace)++] = r;
		if (r < 0)
			return r;
		if (!(r & HSC_RET_VICTIM)) {
			set_val(t, ssz, HSC_RET_IDX(r), cur_val);
			return 0;
		}
		/* evict the victim, put cur in its place */
		__u32 idx = HSC_RET_IDX(r), zero = 0, vv;
		__u8 *slot = t + (size_t)idx * ssz;

		memcpy(tmp, slot + 4, len);
		vv = get_val(t, ssz, idx);
		memcpy(slot, &zero, 4);
		r2 = f(cur, len, t, tb, HSC_ARG(d, HSC_OP_INSERT, kicks[n], ssz));
		trace[(*ntrace)++] = r2;
		if (r2 != (int)(idx | HSC_RET_NEW))
			return -1000; /* API contract violated */
		set_val(t, ssz, idx, cur_val);
		memcpy(cur, tmp, len);
		cur_val = vv;
	}
	return 1;
}

static void make_key(__u8 *k, __u32 len, __u32 id, __u32 salt)
{
	/* structured keys (like packet 5-tuples): mostly constant bytes */
	for (__u32 i = 0; i < len; i++)
		k[i] = (__u8)(0x40 + i);
	for (__u32 i = 0; i < 4 && i < len; i++)
		k[i] ^= (__u8)((id ^ salt) >> (8 * i));
	if (len > 4)
		k[len - 1] ^= (__u8)(salt >> 3);
}

/* ---------------- T1 ---------------------------------------------------- */
static void t1_lanes(void)
{
	__u8 key[96], table[64];

	for (int i = 0; i < 8; i++)
		for (int j = i + 1; j < 8; j++)
			CHECK(hsc_seeds[i] != hsc_seeds[j], "seed %d == %d", i, j);

	memset(table, 0, sizeof(table));
	for (__u32 len = 1; len <= 80; len++) {
		for (int rep = 0; rep < 200; rep++) {
			struct hsc_probe pr;

			for (__u32 i = 0; i < len; i++)
				key[i] = (__u8)rnd();
			/* N = 2^31 would overflow the offset; use idx_mask with
			 * slot 8 bytes and a 8-slot table, check raw lanes via
			 * idx_mask = all ones on a table we never gather from:
			 * instead compare the masked indices for several masks */
			for (__u32 lg = 0; lg <= 3; lg++) {
				__u32 mask = (1u << lg) - 1;

				hsc_probe_avx2(key, len, table, mask, 8, 7, &pr);
				for (int i = 0; i < 7; i++)
					CHECK(pr.idx[i] == (bloom_xxh32(key, len, hsc_seeds[i]) & mask),
					      "len %u lane %d idx", len, i);
				CHECK(pr.sig == hsc_sig_of(bloom_xxh32(key, len, hsc_seeds[7])),
				      "len %u sig", len);
				CHECK(pr.match == 0 && pr.empty == 0x7f,
				      "empty table masks %x %x", pr.match, pr.empty);
			}
		}
	}
}

/* ---------------- T2 / T3 ----------------------------------------------- */
static void t2_equivalence(void)
{
	static const __u32 lens[] = { 1, 3, 4, 13, 16, 17, 37, 64 };
	static const __u32 lg_slots[] = { 0, 1, 4, 10, 14 };
	__u8 key[96], kicks[64];
	int trace[3][256], nt[3];

	for (__u32 d = 1; d <= 7; d++)
	for (size_t li = 0; li < sizeof(lens) / sizeof(lens[0]); li++)
	for (size_t si = 0; si < sizeof(lg_slots) / sizeof(lg_slots[0]); si++)
	for (__u32 extra = 4; extra <= 12; extra += 8) {
		__u32 len = lens[li], n = 1u << lg_slots[si];
		__u32 ssz = ((4 + len + 3) & ~3u) + extra; /* value at ssz-4 */
		__u32 tb = n * ssz;
		__u8 *t[3];
		__u32 nins = n * (d >= 3 ? 85 : d == 2 ? 45 : 20) / 100 + 1;
		__u32 salt = (__u32)rnd();
		int dropped = 0;

		/* make_key is injective only for id < 256^len: keep keys unique */
		if (len < 4 && nins > (1u << (8 * len)))
			nins = 1u << (8 * len);

		for (int m = 0; m < 3; m++)
			t[m] = calloc(1, tb);

		for (__u32 id = 0; id < nins; id++) {
			int rr[3];

			make_key(key, len, id, salt);
			for (int i = 0; i < 64; i++)
				kicks[i] = (__u8)rnd();
			for (int m = 0; m < 3; m++) {
				nt[m] = 0;
				rr[m] = insert_walk(impls[m], t[m], tb, d, ssz, key,
						    len, id ^ 0x5a5a0000u, kicks,
						    64, trace[m], &nt[m]);
			}
			CHECK(rr[0] >= 0, "ref walk error %d", rr[0]);
			for (int m = 1; m < 3; m++) {
				CHECK(rr[m] == rr[0] && nt[m] == nt[0] &&
				      !memcmp(trace[m], trace[0], nt[0] * sizeof(int)),
				      "%s walk differs d=%u len=%u n=%u id=%u",
				      impl_name[m], d, len, n, id);
			}
			dropped += rr[0] == 1;
			/* re-inserting an existing key must return its slot */
			if (rr[0] == 0) {
				int r0 = ref_run(key, len, t[0], tb,
						 HSC_ARG(d, HSC_OP_INSERT, 0, ssz));
				for (int m = 1; m < 3; m++) {
					int r = impls[m](key, len, t[m], tb,
							 HSC_ARG(d, HSC_OP_INSERT, 0, ssz));
					CHECK(r == r0, "%s reinsert %d vs %d", impl_name[m], r, r0);
				}
			}
		}
		for (int m = 1; m < 3; m++)
			CHECK(!memcmp(t[m], t[0], tb), "%s table bytes differ d=%u len=%u n=%u",
			      impl_name[m], d, len, n);

		/* T3: members found with their value, fresh keys not found */
		__u32 found = 0;
		for (__u32 id = 0; id < nins; id++) {
			int r[3];

			make_key(key, len, id, salt);
			for (int m = 0; m < 3; m++)
				r[m] = impls[m](key, len, t[m], tb,
						HSC_ARG(d, HSC_OP_LOOKUP, 0, ssz));
			CHECK(r[1] == r[0] && r[2] == r[0], "lookup member differs");
			if (r[0] >= 0) {
				found++;
				CHECK(get_val(t[0], ssz, r[0]) == (id ^ 0x5a5a0000u),
				      "member value wrong d=%u len=%u n=%u", d, len, n);
			}
		}
		/* each dropped walk loses exactly one key */
		CHECK(found + dropped == nins, "found %u + dropped %d != %u (d=%u n=%u)",
		      found, dropped, nins, d, n);
		for (__u32 c = 0; c < 2000; c++) {
			int r[3];

			make_key(key, len, c, salt ^ 0xdeadbeefu);
			for (int m = 0; m < 3; m++)
				r[m] = impls[m](key, len, t[m], tb,
						HSC_ARG(d, HSC_OP_LOOKUP, 0, ssz));
			CHECK(r[1] == r[0] && r[2] == r[0], "lookup fresh differs");
			/* a fresh key may equal a member key only by accident of
			 * make_key with tiny len; check against membership */
			if (r[0] >= 0)
				CHECK(!memcmp(t[0] + (size_t)r[0] * ssz + 4, key, len),
				      "fresh key matched a different key");
		}
		for (int m = 0; m < 3; m++)
			free(t[m]);
	}
}

/* ---------------- T4: signature collisions ------------------------------ */
static void t4_sig_collision(void)
{
	/* write a slot whose sig equals the key's sig but whose key differs */
	__u32 ssz = 24, n = 16, tb = n * ssz, d = 4;
	__u8 key[13], other[13];
	__u8 *t = calloc(1, tb);

	for (int rep = 0; rep < 1000; rep++) {
		for (int i = 0; i < 13; i++)
			key[i] = (__u8)rnd();
		memcpy(other, key, 13);
		other[rnd() % 13] ^= (__u8)(1 + rnd() % 255);
		memset(t, 0, tb);
		__u32 sig = hsc_sig_of(bloom_xxh32(key, 13, hsc_seeds[7]));
		for (__u32 i = 0; i < d; i++) {
			__u32 idx = bloom_xxh32(key, 13, hsc_seeds[i]) & (n - 1);

			memcpy(t + idx * ssz, &sig, 4);
			memcpy(t + idx * ssz + 4, other, 13);
		}
		for (int m = 0; m < 3; m++) {
			int r = impls[m](key, 13, t, tb,
					 HSC_ARG(d, HSC_OP_LOOKUP, 0, ssz));
			CHECK(r == -ENOENT, "%s: sig collision reported as hit (%d)",
			      impl_name[m], r);
		}
	}
	free(t);
}

/*
 * T4b: a key whose signature hash is exactly 0 (found by brute force over
 * all 4-byte keys): it must be stored with sig 1, never with the "empty"
 * marker 0, and be found again by every implementation.
 */
static void t4b_zero_sig(void)
{
	const __u32 zkey = 0x93adb525u, ssz = 8, n = 64, tb = n * ssz;
	__u8 *t[3];
	struct hsc_probe pr;

	CHECK(bloom_xxh32(&zkey, 4, hsc_seeds[7]) == 0, "zero-sig key is not");
	hsc_probe_avx2(&zkey, 4, (__u8[512]){ 0 }, n - 1, ssz, 7, &pr);
	CHECK(pr.sig == 1, "probe sig of zero-hash key = %u", pr.sig);
	for (int m = 0; m < 3; m++) {
		t[m] = calloc(1, tb);
		int r = impls[m](&zkey, 4, t[m], tb, HSC_ARG(3, HSC_OP_INSERT, 0, ssz));
		CHECK(r >= 0 && (r & HSC_RET_NEW), "%s insert zero-sig %d", impl_name[m], r);
		__u32 s;
		memcpy(&s, t[m] + (size_t)HSC_RET_IDX(r) * ssz, 4);
		CHECK(s == 1, "%s stored sig %u", impl_name[m], s);
		int r2 = impls[m](&zkey, 4, t[m], tb, HSC_ARG(3, HSC_OP_LOOKUP, 0, ssz));
		CHECK(r2 == (int)HSC_RET_IDX(r), "%s lookup zero-sig %d", impl_name[m], r2);
		int r3 = impls[m](&zkey, 4, t[m], tb, HSC_ARG(3, HSC_OP_INSERT, 0, ssz));
		CHECK(r3 == r2, "%s re-insert zero-sig %d", impl_name[m], r3);
	}
	CHECK(!memcmp(t[1], t[0], tb) && !memcmp(t[2], t[0], tb), "zero-sig tables differ");
	for (int m = 0; m < 3; m++)
		free(t[m]);
}

/* ---------------- T5: invalid arguments --------------------------------- */
static void t5_invalid(void)
{
	__u8 key[13] = { 1 }, t[24 * 16], copy[sizeof(t)];
	struct { __u32 len, tb, arg; const char *what; } bad[] = {
		{ 13, sizeof(t), HSC_ARG(0, 0, 0, 24), "d=0" },
		{ 13, sizeof(t), HSC_ARG(8, 0, 0, 24), "d=8" },
		{ 13, sizeof(t), HSC_ARG(15, 0, 0, 24), "d=15" },
		{ 13, sizeof(t), HSC_ARG(4, 2, 0, 24), "op=2" },
		{ 13, sizeof(t), HSC_ARG(4, 15, 0, 24), "op=15" },
		{ 0, sizeof(t), HSC_ARG(4, 0, 0, 24), "len=0" },
		{ 21, sizeof(t), HSC_ARG(4, 0, 0, 24), "slot < 4+len" },
		{ 13, sizeof(t), HSC_ARG(4, 0, 0, 22), "slot % 4" },
		{ 13, sizeof(t), HSC_ARG(4, 0, 0, 0), "slot 0" },
		{ 13, 0, HSC_ARG(4, 0, 0, 24), "table 0" },
		{ 13, 24 * 12, HSC_ARG(4, 0, 0, 24), "12 slots" },
		{ 13, sizeof(t) - 1, HSC_ARG(4, 0, 0, 24), "table % slot" },
		{ 13, sizeof(t), HSC_ARG(4, 1, 0, 20), "16*24 B / 20" },
	};

	for (size_t i = 0; i < sizeof(t); i++)
		t[i] = (__u8)rnd();
	memcpy(copy, t, sizeof(t));
	for (size_t b = 0; b < sizeof(bad) / sizeof(bad[0]); b++)
		for (int m = 0; m < 3; m++) {
			int r = impls[m](key, bad[b].len, t, bad[b].tb, bad[b].arg);
			CHECK(r == -EINVAL, "%s %s -> %d", impl_name[m], bad[b].what, r);
		}
	CHECK(!memcmp(t, copy, sizeof(t)), "table modified by invalid call");
	/* oversize table (only the size is checked, no access happens) */
	for (int m = 0; m < 3; m++)
		CHECK(impls[m](key, 13, t, (1u << 30) + 32, HSC_ARG(4, 0, 0, 32)) == -EINVAL,
		      "%s > 2^30", impl_name[m]);
}

/* ---------------- T6: achievable load factor ---------------------------- */
#define T6_KICKS 500
#define T6_TRIALS 5

/*
 * Control: the same bounded random-walk insertion, but every key gets d
 * truly random candidates (ideal hash functions). If XXH32 under hsc_seeds
 * behaves like independent random hashes, both reach the same load.
 */
static __u32 t6_ideal(__u32 n, __u32 d)
{
	__u32 *owner = malloc(n * sizeof(__u32));
	__u32 (*cand)[8] = malloc((size_t)n * sizeof(*cand));
	__u32 id;

	memset(owner, 0xff, n * sizeof(__u32));
	for (id = 0; id < n; id++) {
		__u32 cur = id, k, placed = 0;

		for (__u32 i = 0; i < d; i++)
			cand[id][i] = (__u32)(rnd() >> 11) & (n - 1);
		for (k = 0; k < T6_KICKS && !placed; k++) {
			__u8 kick = (__u8)rnd();

			for (__u32 i = 0; i < d; i++)
				if (owner[cand[cur][i]] == 0xffffffffu) {
					owner[cand[cur][i]] = cur;
					placed = 1;
					break;
				}
			if (!placed) {
				__u32 v = cand[cur][kick % d], ev = owner[v];

				owner[v] = cur;
				cur = ev;
			}
		}
		if (!placed)
			break;
	}
	free(owner);
	free(cand);
	return id;
}

static __u32 t6_api(__u32 n, __u32 d, int structured)
{
	const __u32 ssz = 24, tb = n * ssz;
	__u8 *t = calloc(1, tb), key[13], kicks[T6_KICKS];
	int trace[2 * T6_KICKS + 4], nt;
	__u32 id, salt = (__u32)rnd();

	for (id = 0; id <= n; id++) {
		if (structured)
			make_key(key, 13, id, salt);
		else
			for (int i = 0; i < 13; i++)
				key[i] = (__u8)rnd();
		for (int i = 0; i < T6_KICKS; i++)
			kicks[i] = (__u8)rnd();
		nt = 0;
		if (insert_walk(simd_run, t, tb, d, ssz, key, 13, id, kicks,
				T6_KICKS, trace, &nt))
			break;
	}
	CHECK(id < n, "%u keys stored in %u slots without a failed walk", id, n);
	free(t);
	return id;
}

static void t6_load(FILE *csv)
{
	const __u32 n = 1u << 16;
	static const char *const kind[3] = { "ideal_random", "xxh32_random_keys",
					     "xxh32_structured_keys" };

	for (__u32 d = 2; d <= 7; d++) {
		double mean[3] = { 0 };

		for (int k = 0; k < 3; k++)
			for (int tr = 0; tr < T6_TRIALS; tr++) {
				__u32 ins = k == 0 ? t6_ideal(n, d) : t6_api(n, d, k == 2);
				double load = (double)ins / n;

				mean[k] += load / T6_TRIALS;
				if (csv)
					fprintf(csv, "%u,%u,%d,%s,%d,%.6f\n", d, n, T6_KICKS,
						kind[k], tr, load);
			}
		printf("  T6 d=%u: load at first failed walk (%d kicks, mean of %d): "
		       "ideal %.4f  xxh32/random keys %.4f  xxh32/structured keys %.4f\n",
		       d, T6_KICKS, T6_TRIALS, mean[0], mean[1], mean[2]);
		/* hash family must not be worse than ideal random hashing */
		CHECK(mean[1] >= mean[0] - 0.02 && mean[2] >= mean[0] - 0.02,
		      "d=%u: xxh32 load (%.4f / %.4f) well below ideal %.4f", d,
		      mean[1], mean[2], mean[0]);
	}
}

/* ---------------- bench ------------------------------------------------- */
static double now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1e9 + ts.tv_nsec;
}

static void bench(void)
{
	const __u32 n = 1u << 16, ssz = 24, tb = n * ssz, nk = 4096;
	__u8 (*keys)[16] = malloc(nk * 16), (*fresh)[16] = malloc(nk * 16);
	__u8 kicks[500];
	int trace[1100], nt;
	volatile int sink = 0;

	printf("mode,d,workload,ns_per_lookup\n");
	for (__u32 d = 1; d <= 7; d++) {
		__u8 *t = calloc(1, tb);
		__u32 nins = n * 45 / 100;

		for (__u32 id = 0; id < nins; id++) {
			__u8 key[13];

			for (int i = 0; i < 13; i++)
				key[i] = (__u8)rnd();
			if (id < nk)
				memcpy(keys[id], key, 13);
			for (int i = 0; i < 500; i++)
				kicks[i] = (__u8)rnd();
			nt = 0;
			insert_walk(simd_run, t, tb, d, ssz, key, 13, id, kicks,
				    d == 1 ? 1 : 500, trace, &nt);
		}
		for (__u32 i = 0; i < nk; i++)
			for (int j = 0; j < 13; j++)
				fresh[i][j] = (__u8)rnd();
		for (int mode = 0; mode < 2; mode++)
			for (int wl = 0; wl < 2; wl++) {
				const int iters = 2000000;
				double t0 = now_ns();

				for (int i = 0; i < iters; i++)
					sink += hsc_run_packed(wl ? fresh[i & (nk - 1)] : keys[i & (nk - 1)],
							       13, t, tb, HSC_ARG(d, 0, 0, ssz),
							       mode ? HSC_MODE_SIMD : HSC_MODE_SCALAR);
				printf("%s,%u,%s,%.2f\n", mode ? "simd" : "scalar", d,
				       wl ? "miss" : "hit", (now_ns() - t0) / iters);
			}
		free(t);
	}
	free(keys);
	free(fresh);
}

int main(int argc, char **argv)
{
	FILE *csv = NULL;

	setvbuf(stdout, NULL, _IOLBF, 0);

	if (argc > 1 && !strcmp(argv[1], "--bench")) {
		bench();
		return 0;
	}
	if (argc > 2 && !strcmp(argv[1], "--load-csv"))
		csv = fopen(argv[2], "w");
	if (csv)
		fprintf(csv, "d,slots,max_kicks,hash,trial,load_at_first_failure\n");

	t1_lanes();
	printf("  T1 lanes: %lu checks\n", checks);
	t2_equivalence();
	printf("  T2/T3 equivalence + cuckoo: %lu checks\n", checks);
	t4_sig_collision();
	t4b_zero_sig();
	t5_invalid();
	t6_load(csv);
	if (csv)
		fclose(csv);
	printf("unit test: %lu checks, %lu failures -> %s\n", checks, failures,
	       failures ? "FAIL" : "PASS");
	return failures != 0;
}
