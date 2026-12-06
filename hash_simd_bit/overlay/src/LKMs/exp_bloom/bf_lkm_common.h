/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Bloom Filter NF - Kernel (LKM) mode, shared by bf_{2,4,6,8}.c.
 * Registered as BPF_MAP_TYPE_STATIC_CUSTOM_MAP (author's patch, same as
 * exp5 sk_cm_*.ko). The Bloom operations are the SAME inline functions as
 * the eNetSTL kfunc (../eNetSTL/ext_hash_simd_bit.h), called directly in C
 * instead of through a kfunc: this mode is the "no BPF boundary" upper bound.
 *
 * Define BF_K (number of hash functions) before including this file.
 */
#include <linux/module.h>
#include <linux/errno.h>
#include <linux/types.h>
#include <linux/bpf.h>
#include <linux/percpu.h>
#include <linux/slab.h>

#include "../eNetSTL/common.h"
#include "../eNetSTL/xxhash_simd.h"
#include "../eNetSTL/ext_hash_simd_bit.h"

#ifndef BF_K
#error "define BF_K"
#endif
#define BF_SHIFT 16 /* m = 65536 bits, same as the BPF modes' default */
#define BF_BYTES (1U << (BF_SHIFT - 3))
#define BF_KEY_SIZE 16 /* struct bf_key: 13-byte 5-tuple + 3 pad */

#define bf_log(level, fmt, ...)                                       \
	pr_##level("%s: " fmt " (%s @ line %d)\n", THIS_MODULE->name, \
		   ##__VA_ARGS__, __func__, __LINE__)

struct bf_table {
	u32 w[BF_BYTES / 4];
} __attribute__((aligned(64)));

struct bf_map {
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
static __m256i bf_seeds_vec;
static u32 bf_found = 1; /* lookup returns &bf_found when maybe present */

static int bf_alloc_check(union bpf_attr *attr)
{
	if (attr->key_size != BF_KEY_SIZE || attr->value_size != sizeof(u32)) {
		bf_log(err, "invalid key/value size: %u/%u", attr->key_size,
		       attr->value_size);
		return -EINVAL;
	}
	return 0;
}

static struct bpf_map *bf_alloc(union bpf_attr *attr)
{
	struct bf_map *map;

	map = kvzalloc(sizeof(*map), GFP_USER | __GFP_NOWARN);
	if (!map)
		return ERR_PTR(-ENOMEM);
	map->table = alloc_percpu_gfp(struct bf_table,
				      GFP_USER | __GFP_NOWARN | __GFP_ZERO);
	if (!map->table) {
		kvfree(map);
		return ERR_PTR(-ENOMEM);
	}
	return &map->map;
}

static void bf_free(struct bpf_map *map)
{
	if (!map)
		return;
	free_percpu(((struct bf_map *)map)->table);
	kvfree(map);
}

/* lookup = Bloom test: non-NULL means "maybe present" */
static void *bf_lookup_elem(struct bpf_map *map, void *key)
{
	struct bf_table *t = this_cpu_ptr(((struct bf_map *)map)->table);

	return hash_simd_bit_test((const struct pkt_5tuple *)key,
				  &bf_seeds_vec, t->w, BF_BYTES, BF_K) == 1 ?
		       &bf_found :
		       NULL;
}

/* update = Bloom insert */
static long bf_update_elem(struct bpf_map *map, void *key, void *value,
			   u64 flags)
{
	struct bf_table *t = this_cpu_ptr(((struct bf_map *)map)->table);

	return hash_simd_bit_set((const struct pkt_5tuple *)key, &bf_seeds_vec,
				 t->w, BF_BYTES, BF_K) == HASH_SIMD_BIT_ERR ?
		       -EINVAL :
		       0;
}

static u64 bf_mem_usage(const struct bpf_map *map)
{
	return sizeof(struct bf_map) +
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

static int __init bf_init(void)
{
	int ret;

	xxh_init();
	bf_seeds_vec = _mm256_loadu_si256((const __m256i_u *)bf_seeds);
	ret = bpf_register_static_cmap(&bf_ops, THIS_MODULE);
	if (ret)
		bf_log(err, "failed to register static cmap: %d", ret);
	else
		bf_log(info, "initialized (k=%d, m=%u bits)", BF_K,
		       1U << BF_SHIFT);
	return ret;
}

static void __exit bf_exit(void)
{
	bpf_unregister_static_cmap(THIS_MODULE);
}

module_init(bf_init);
module_exit(bf_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Bloom filter LKM (static custom map) using hash_simd_bit");
