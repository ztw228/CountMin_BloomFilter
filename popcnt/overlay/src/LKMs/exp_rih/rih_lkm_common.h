// SPDX-License-Identifier: GPL-2.0
// Shared Kernel/LKM Wide-Bitmap Rank-Indexed Hashing (RIH) implementation.
// Included by rih_{64,256,512,1024}.c which define RIH_BITMAP_BYTES & RIH_BITS_SHIFT.

#include <linux/bpf.h>
#include <linux/cpumask.h>
#include <linux/errno.h>
#include <linux/module.h>
#include <linux/percpu.h>
#include <linux/slab.h>
#include <linux/types.h>

#include "../eNetSTL/ext_popcnt.h"

#ifndef RIH_BITMAP_BYTES
#error "RIH_BITMAP_BYTES must be defined before including rih_lkm_common.h"
#endif

#ifndef RIH_BITS_SHIFT
#error "RIH_BITS_SHIFT must be defined before including rih_lkm_common.h"
#endif

#define RIH_SEED 0xec5853U
#define RIH_BITMAP_WORDS (RIH_BITMAP_BYTES / sizeof(u64))
#define RIH_MAX_ENTRIES 2048
#define RIH_OCCUPANCY_PATTERN 0x1111111111111111ULL
#define RIH_KEY_SIZE 16
#define RIH_PKT5_SIZE 13

struct rih_entry {
	u32 fp;
	u32 pkt_cnt;
};

struct rih_table {
	u32 init;
	u32 pad;
	u64 bitmap[RIH_BITMAP_WORDS];
	struct rih_entry entries[RIH_MAX_ENTRIES];
};

struct rih_custom_map {
	struct bpf_map map;
	struct rih_table __percpu *table;
};

extern int bpf_register_static_cmap(struct bpf_map_ops *map,
				    struct module *owner);
extern void bpf_unregister_static_cmap(struct module *owner);

static inline u32 rih_rotl32(u32 x, int r)
{
	return (x << r) | (x >> (32 - r));
}

/* Exact 13-byte xxHash32 matching src/bpf_kern/xxhash.h */
static inline u32 rih_xxh32_pkt5(const void *input, u32 seed)
{
	const u32 P1 = 2654435761U;
	const u32 P2 = 2246822519U;
	const u32 P3 = 3266489917U;
	const u32 P4 = 668265263U;
	const u32 P5 = 374761393U;
	const u8 *p = (const u8 *)input;
	u32 h32 = seed + P5 + RIH_PKT5_SIZE;
	u32 k0, k1, k2;

	__builtin_memcpy(&k0, p + 0, 4);
	__builtin_memcpy(&k1, p + 4, 4);
	__builtin_memcpy(&k2, p + 8, 4);

	h32 = rih_rotl32(h32 + k0 * P3, 17) * P4;
	h32 = rih_rotl32(h32 + k1 * P3, 17) * P4;
	h32 = rih_rotl32(h32 + k2 * P3, 17) * P4;
	h32 = rih_rotl32(h32 + (u32)p[12] * P5, 11) * P1;

	h32 ^= h32 >> 15;
	h32 *= P2;
	h32 ^= h32 >> 13;
	h32 *= P3;
	h32 ^= h32 >> 16;
	return h32;
}

static inline u32 rih_make_fp(u32 h)
{
	return (h ^ 0x9e3779b9U) | 1U;
}

static noinline void rih_init_table(struct rih_table *tbl, u32 word_idx,
				    u32 bit_off, u32 fp)
{
	u32 i;
	int pre;
	u32 rank;
	u64 mask;

	for (i = 0; i < RIH_BITMAP_WORDS; i++)
		tbl->bitmap[i] = RIH_OCCUPANCY_PATTERN;

	tbl->bitmap[word_idx] |= (1ULL << bit_off);

	pre = popcnt_mem(tbl->bitmap, (u64)word_idx << 3);
	mask = (1ULL << bit_off) - 1ULL;
	rank = (u32)(pre > 0 ? pre : 0) + popcnt_u64(tbl->bitmap[word_idx] & mask);

	if (rank < RIH_MAX_ENTRIES) {
		tbl->entries[rank].fp = fp;
		tbl->entries[rank].pkt_cnt = 0;
	}
	tbl->init = 1;
}

static int rih_alloc_check(union bpf_attr *attr)
{
	if (attr->key_size != RIH_KEY_SIZE)
		return -EINVAL;
	return 0;
}

static struct bpf_map *rih_alloc(union bpf_attr *attr)
{
	struct rih_custom_map *map;
	struct rih_table __percpu *table;
	int cpu;

	map = kvzalloc(sizeof(*map), GFP_USER | __GFP_NOWARN);
	if (!map)
		return ERR_PTR(-ENOMEM);

	table = alloc_percpu_gfp(struct rih_table,
				 GFP_USER | __GFP_NOWARN | __GFP_ZERO);
	if (!table) {
		kvfree(map);
		return ERR_PTR(-ENOMEM);
	}

	for_each_possible_cpu(cpu) {
		struct rih_table *tbl = per_cpu_ptr(table, cpu);
		memset(tbl, 0, sizeof(*tbl));
	}

	map->table = table;
	return (struct bpf_map *)map;
}

static void rih_free(struct bpf_map *map)
{
	if (!map)
		return;
	free_percpu(((struct rih_custom_map *)map)->table);
	kvfree(map);
}

static void *rih_lookup_elem(struct bpf_map *map, void *key)
{
	struct rih_table *tbl;
	u32 h, bit_pos, word_idx, bit_off, fp, rank;
	u64 word, mask;
	int pre;

	if (unlikely(!map || !key))
		return NULL;

	tbl = this_cpu_ptr(((struct rih_custom_map *)map)->table);

	h = rih_xxh32_pkt5(key, RIH_SEED);
	bit_pos = h >> (32 - RIH_BITS_SHIFT);
	word_idx = (bit_pos >> 6) & (RIH_BITMAP_WORDS - 1);
	bit_off = bit_pos & 63U;
	fp = rih_make_fp(h);

	if (unlikely(!tbl->init))
		rih_init_table(tbl, word_idx, bit_off, fp);

	word = READ_ONCE(tbl->bitmap[word_idx]);
	if (unlikely(((word >> bit_off) & 1ULL) == 0))
		return NULL;

	pre = popcnt_mem(tbl->bitmap, (u64)word_idx << 3);
	if (unlikely(pre < 0))
		return NULL;
	mask = (1ULL << bit_off) - 1ULL;
	rank = (u32)pre + popcnt_u64(word & mask);

	if (unlikely(rank >= RIH_MAX_ENTRIES))
		return NULL;
	if (unlikely(tbl->entries[rank].fp != fp))
		return NULL;

	tbl->entries[rank].pkt_cnt += 1;
	return &tbl->entries[rank].pkt_cnt;
}

static u64 rih_mem_usage(const struct bpf_map *map)
{
	return sizeof(struct rih_custom_map) +
	       num_possible_cpus() * sizeof(struct rih_table);
}

static struct bpf_map_ops rih_ops = {
	.map_alloc_check = rih_alloc_check,
	.map_alloc = rih_alloc,
	.map_free = rih_free,
	.map_lookup_elem = rih_lookup_elem,
	.map_mem_usage = rih_mem_usage,
};

static int __init rih_module_init(void)
{
	int ret = bpf_register_static_cmap(&rih_ops, THIS_MODULE);
	if (ret != 0) {
		pr_err("%s: failed to register static cmap: %d\n",
		       THIS_MODULE->name, ret);
		return ret;
	}
	pr_info("%s: Rank-Indexed Hashing LKM (bitmap=%dB) initialized\n",
		THIS_MODULE->name, RIH_BITMAP_BYTES);
	return 0;
}

static void __exit rih_module_exit(void)
{
	bpf_unregister_static_cmap(THIS_MODULE);
	pr_info("%s: exiting\n", THIS_MODULE->name);
}

module_init(rih_module_init);
module_exit(rih_module_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("eNetSTL Extension Team");
MODULE_DESCRIPTION("Wide-Bitmap Rank-Indexed Hashing Kernel LKM");
MODULE_VERSION("0.1");
