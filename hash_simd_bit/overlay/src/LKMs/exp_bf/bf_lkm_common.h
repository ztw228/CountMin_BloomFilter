// SPDX-License-Identifier: GPL-2.0
// Shared Kernel/LKM Bloom Filter implementation (BPF_MAP_TYPE_STATIC_CUSTOM_MAP).
// Included by bf_{2,4,6,8}.c which define HASHFN_N.

#include <linux/bpf.h>
#include <linux/cpumask.h>
#include <linux/errno.h>
#include <linux/module.h>
#include <linux/percpu.h>
#include <linux/slab.h>
#include <linux/types.h>

#include "../eNetSTL/crc.h"
#include "../eNetSTL/xxhash_simd.h"

#ifndef HASHFN_N
#error "HASHFN_N must be defined before including bf_lkm_common.h"
#endif

#if HASHFN_N <= 2
#define USE_CRC
#elif HASHFN_N > 8
#error "Unsupported HASHFN_N (> 8)"
#endif

#define BF_BYTES 8192
#define BF_U64_WORDS (BF_BYTES / sizeof(u64))
#define BF_BITS (BF_BYTES * 8)
#define BF_BIT_MASK (BF_BITS - 1)
#define BF_KEY_SIZE 16
#define BF_PKT5_SIZE 13

struct bf_table {
	u32 hit_val;
	u32 pad;
	u64 words[BF_U64_WORDS];
};

struct bf_custom_map {
	struct bpf_map map;
	struct bf_table __percpu *table;
};

extern int bpf_register_static_cmap(struct bpf_map_ops *map,
				    struct module *owner);
extern void bpf_unregister_static_cmap(struct module *owner);

static const u32 bf_seeds[8] = {
	0xec5853, 0xec5859, 0xec5861, 0xec587f,
	0xec58a7, 0xec58b3, 0xec58c7, 0xec58d1,
};

#ifndef USE_CRC
static __m256i BF_SEEDS_VEC;
#endif

static int bf_alloc_check(union bpf_attr *attr)
{
	if (attr->key_size != BF_KEY_SIZE)
		return -EINVAL;
	return 0;
}

static struct bpf_map *bf_alloc(union bpf_attr *attr)
{
	struct bf_custom_map *map;
	struct bf_table __percpu *table;
	int cpu;

	map = kvzalloc(sizeof(*map), GFP_USER | __GFP_NOWARN);
	if (!map)
		return ERR_PTR(-ENOMEM);

	table = alloc_percpu_gfp(struct bf_table,
				 GFP_USER | __GFP_NOWARN | __GFP_ZERO);
	if (!table) {
		kvfree(map);
		return ERR_PTR(-ENOMEM);
	}

	for_each_possible_cpu(cpu) {
		struct bf_table *tbl = per_cpu_ptr(table, cpu);
		memset(tbl, 0, sizeof(*tbl));
		tbl->hit_val = 1;
	}

	map->table = table;
	return (struct bpf_map *)map;
}

static void bf_free(struct bpf_map *map)
{
	if (!map)
		return;
	free_percpu(((struct bf_custom_map *)map)->table);
	kvfree(map);
}

static long bf_update_elem(struct bpf_map *map, void *key, void *value,
			   u64 flags)
{
	struct bf_table *tbl;

	if (unlikely(!map || !key))
		return -EINVAL;

	tbl = this_cpu_ptr(((struct bf_custom_map *)map)->table);

#ifdef USE_CRC
	for (int i = 0; i < HASHFN_N; i++) {
		u32 h = crc32c(key, BF_PKT5_SIZE, bf_seeds[i]);
		u64 bit_idx = (u64)h & BF_BIT_MASK;
		u64 word_idx = bit_idx >> 6;
		u64 mask = 1ULL << (bit_idx & 63);
		u64 word = READ_ONCE(tbl->words[word_idx]);
		if ((word & mask) == 0)
			WRITE_ONCE(tbl->words[word_idx], word | mask);
	}
#else
	const __m256i hashes_vec =
		xxh32_avx2_pkt5((const struct pkt_5tuple *)key, &BF_SEEDS_VEC);
	const u32 *hashes = (const u32 *)&hashes_vec;

	for (int i = 0; i < HASHFN_N; i++) {
		u64 bit_idx = (u64)hashes[i] & BF_BIT_MASK;
		u64 word_idx = bit_idx >> 6;
		u64 mask = 1ULL << (bit_idx & 63);
		u64 word = READ_ONCE(tbl->words[word_idx]);
		if ((word & mask) == 0)
			WRITE_ONCE(tbl->words[word_idx], word | mask);
	}
#endif
	return 0;
}

static void *bf_lookup_elem(struct bpf_map *map, void *key)
{
	struct bf_table *tbl;

	if (unlikely(!map || !key))
		return NULL;

	tbl = this_cpu_ptr(((struct bf_custom_map *)map)->table);

#ifdef USE_CRC
	for (int i = 0; i < HASHFN_N; i++) {
		u32 h = crc32c(key, BF_PKT5_SIZE, bf_seeds[i]);
		u64 bit_idx = (u64)h & BF_BIT_MASK;
		u64 word_idx = bit_idx >> 6;
		u64 mask = 1ULL << (bit_idx & 63);
		if ((READ_ONCE(tbl->words[word_idx]) & mask) == 0)
			return NULL;
	}
#else
	const __m256i hashes_vec =
		xxh32_avx2_pkt5((const struct pkt_5tuple *)key, &BF_SEEDS_VEC);
	const u32 *hashes = (const u32 *)&hashes_vec;

	for (int i = 0; i < HASHFN_N; i++) {
		u64 bit_idx = (u64)hashes[i] & BF_BIT_MASK;
		u64 word_idx = bit_idx >> 6;
		u64 mask = 1ULL << (bit_idx & 63);
		if ((READ_ONCE(tbl->words[word_idx]) & mask) == 0)
			return NULL;
	}
#endif
	return &tbl->hit_val;
}

static u64 bf_mem_usage(const struct bpf_map *map)
{
	return sizeof(struct bf_custom_map) +
	       num_possible_cpus() * sizeof(struct bf_table);
}

static struct bpf_map_ops bf_ops = {
	.map_alloc_check = bf_alloc_check,
	.map_alloc = bf_alloc,
	.map_free = bf_free,
	.map_lookup_elem = bf_lookup_elem,
	.map_update_elem = bf_update_elem,
	.map_mem_usage = bf_mem_usage,
};

static int __init bf_module_init(void)
{
	int ret = bpf_register_static_cmap(&bf_ops, THIS_MODULE);
	if (ret != 0) {
		pr_err("%s: failed to register static cmap: %d\n",
		       THIS_MODULE->name, ret);
		return ret;
	}
#ifndef USE_CRC
	xxh_init();
	BF_SEEDS_VEC = _mm256_loadu_si256((const __m256i_u *)bf_seeds);
#endif
	pr_info("%s: Bloom Filter LKM (k=%d) initialized\n",
		THIS_MODULE->name, HASHFN_N);
	return 0;
}

static void __exit bf_module_exit(void)
{
	bpf_unregister_static_cmap(THIS_MODULE);
	pr_info("%s: exiting\n", THIS_MODULE->name);
}

module_init(bf_module_init);
module_exit(bf_module_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("eNetSTL Extension Team");
MODULE_DESCRIPTION("Bloom Filter Kernel LKM implementation");
MODULE_VERSION("0.1");
