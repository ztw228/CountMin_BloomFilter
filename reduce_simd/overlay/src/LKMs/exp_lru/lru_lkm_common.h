// SPDX-License-Identifier: GPL-2.0
// Shared Kernel/LKM set-associative LRU Flow Cache implementation.
// Included by lru_{8,16,32,64}.c which define LRU_WAYS.
// Same algorithm / workload as src/bpf_kern/exp_lru/*.c:
//   lookup with AVX2 16-bit tag compare (__find_u16_avx from cmp_alg.h),
//   eviction with reduce_min_u32 (ext_reduce_simd.h).

#include <linux/bpf.h>
#include <linux/cpumask.h>
#include <linux/errno.h>
#include <linux/module.h>
#include <linux/percpu.h>
#include <linux/slab.h>
#include <linux/types.h>

#include "../eNetSTL/cmp_alg.h"
#include "../eNetSTL/ext_reduce_simd.h"

#ifndef LRU_WAYS
#error "LRU_WAYS must be defined before including lru_lkm_common.h"
#endif

#define LRU_SEED 0xec5853U
#define LRU_SETS 64
#define LRU_SET_MASK (LRU_SETS - 1)
#define LRU_MAX_WAYS 64
#ifndef LRU_FLOW_MASK
#define LRU_FLOW_MASK 0xffffffffU
#endif
#define LRU_KEY_SIZE 16
#define LRU_PKT5_SIZE 13

struct lru_set {
	u16 tags[LRU_MAX_WAYS];
	u32 ts[LRU_MAX_WAYS];
};

struct lru_table {
	u32 clock;
	u32 hits;
	u32 misses;
	u32 pad;
	struct lru_set sets[LRU_SETS];
};

struct lru_custom_map {
	struct bpf_map map;
	struct lru_table __percpu *table;
};

extern int bpf_register_static_cmap(struct bpf_map_ops *map,
				    struct module *owner);
extern void bpf_unregister_static_cmap(struct module *owner);

static inline u32 lru_rotl32(u32 x, int r)
{
	return (x << r) | (x >> (32 - r));
}

/* Exact 13-byte xxHash32 matching src/bpf_kern/xxhash.h (same as exp_rih) */
static inline u32 lru_xxh32_pkt5(const void *input, u32 seed)
{
	const u32 P1 = 2654435761U;
	const u32 P2 = 2246822519U;
	const u32 P3 = 3266489917U;
	const u32 P4 = 668265263U;
	const u32 P5 = 374761393U;
	const u8 *p = (const u8 *)input;
	u32 h32 = seed + P5 + LRU_PKT5_SIZE;
	u32 k0, k1, k2;

	__builtin_memcpy(&k0, p + 0, 4);
	__builtin_memcpy(&k1, p + 4, 4);
	__builtin_memcpy(&k2, p + 8, 4);

	h32 = lru_rotl32(h32 + k0 * P3, 17) * P4;
	h32 = lru_rotl32(h32 + k1 * P3, 17) * P4;
	h32 = lru_rotl32(h32 + k2 * P3, 17) * P4;
	h32 = lru_rotl32(h32 + (u32)p[12] * P5, 11) * P1;

	h32 ^= h32 >> 15;
	h32 *= P2;
	h32 ^= h32 >> 13;
	h32 *= P3;
	h32 ^= h32 >> 16;
	return h32;
}

static int lru_alloc_check(union bpf_attr *attr)
{
	if (attr->key_size != LRU_KEY_SIZE)
		return -EINVAL;
	return 0;
}

static struct bpf_map *lru_alloc(union bpf_attr *attr)
{
	struct lru_custom_map *map;
	struct lru_table __percpu *table;
	int cpu;

	map = kvzalloc(sizeof(*map), GFP_USER | __GFP_NOWARN);
	if (!map)
		return ERR_PTR(-ENOMEM);

	table = alloc_percpu_gfp(struct lru_table,
				 GFP_USER | __GFP_NOWARN | __GFP_ZERO);
	if (!table) {
		kvfree(map);
		return ERR_PTR(-ENOMEM);
	}

	for_each_possible_cpu(cpu) {
		struct lru_table *tbl = per_cpu_ptr(table, cpu);
		memset(tbl, 0, sizeof(*tbl));
	}

	map->table = table;
	return (struct bpf_map *)map;
}

static void lru_free(struct bpf_map *map)
{
	if (!map)
		return;
	free_percpu(((struct lru_custom_map *)map)->table);
	kvfree(map);
}

static void *lru_lookup_elem(struct bpf_map *map, void *key)
{
	struct lru_table *tbl;
	struct lru_set *s;
	u32 clk, h, way = LRU_WAYS, c;
	u16 tag;

	if (unlikely(!map || !key))
		return NULL;

	tbl = this_cpu_ptr(((struct lru_custom_map *)map)->table);
	clk = ++tbl->clock;
	h = lru_xxh32_pkt5(key, LRU_SEED ^ (clk & LRU_FLOW_MASK));
	s = &tbl->sets[h & LRU_SET_MASK];
	tag = (u16)(h >> 16) | 1U;

	for (c = 0; c < (LRU_WAYS + 15) / 16; c++) {
		u32 j = __find_u16_avx(&s->tags[c * 16], tag);
		if (j < 16 && c * 16 + j < LRU_WAYS) {
			way = c * 16 + j;
			break;
		}
	}

	if (way < LRU_WAYS) {
		s->ts[way] = clk;
		tbl->hits++;
	} else {
		u64 r = reduce_min_u32(s->ts, LRU_WAYS);
		u32 idx = (u32)(r >> 32);

		if (unlikely(idx >= LRU_WAYS))
			return NULL;
		s->tags[idx] = tag;
		s->ts[idx] = clk;
		tbl->misses++;
	}
	return &tbl->clock;
}

static u64 lru_mem_usage(const struct bpf_map *map)
{
	return sizeof(struct lru_custom_map) +
	       num_possible_cpus() * sizeof(struct lru_table);
}

static struct bpf_map_ops lru_ops = {
	.map_alloc_check = lru_alloc_check,
	.map_alloc = lru_alloc,
	.map_free = lru_free,
	.map_lookup_elem = lru_lookup_elem,
	.map_mem_usage = lru_mem_usage,
};

static int __init lru_module_init(void)
{
	int ret = bpf_register_static_cmap(&lru_ops, THIS_MODULE);
	if (ret != 0) {
		pr_err("%s: failed to register static cmap: %d\n",
		       THIS_MODULE->name, ret);
		return ret;
	}
	pr_info("%s: LRU flow cache LKM (ways=%d) initialized\n",
		THIS_MODULE->name, LRU_WAYS);
	return 0;
}

static void __exit lru_module_exit(void)
{
	bpf_unregister_static_cmap(THIS_MODULE);
	pr_info("%s: exiting\n", THIS_MODULE->name);
}

module_init(lru_module_init);
module_exit(lru_module_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("eNetSTL Extension Team");
MODULE_DESCRIPTION("Set-associative LRU Flow Cache Kernel LKM");
MODULE_VERSION("0.1");
