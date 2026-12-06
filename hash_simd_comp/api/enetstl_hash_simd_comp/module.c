// SPDX-License-Identifier: GPL-2.0
/*
 * enetstl_hash_simd_comp - minimal, independently loadable module providing
 * the eNetSTL API hash_simd_comp as a BPF kfunc.
 *
 * The eNetSTL paper (EuroSys'25, Table 2, "Shared behavior 2": "computing
 * multiple hash functions based on SIMD and take actions on memory",
 * "comparing after hashing [27]" = d-ary cuckoo) lists hash_simd_comp, but
 * the upstream repository has no implementation. THIS API WAS IMPLEMENTED
 * FROM THE PAPER'S DESCRIPTION; layout and semantics are our design
 * (hash_simd_comp_defs.h).
 *
 * kfuncs:
 *   int bpf_hash_simd_comp(const void *key, u32 key__sz,
 *                          void *table, u32 table__sz,
 *                          u32 arg);          // HSC_ARG(d, op, kick, slot_sz)
 *   bpf_hash_simd_comp_scalar   same, scalar XXH32 (in-kernel baseline)
 *   bpf_hash_simd_comp_noguard  same, AVX2 without kernel_fpu_begin (UNSAFE)
 * The last two are hidden by the kfunc filter unless expose_bench=1.
 *
 * Verifier: "__sz" pairs make the verifier prove that [key, key+key__sz) is
 * readable and [table, table+table__sz) is writable (a map value) before the
 * program is loaded. All slot accesses are at idx * slot_sz + [0, slot_sz)
 * with idx < table__sz / slot_sz, so they stay inside the proven region;
 * what the verifier cannot prove (d, op, slot size, power-of-two slot count)
 * is checked at runtime in hsc_check_args().
 *
 * Concurrency: LOOKUP only reads. INSERT writes key then signature (with
 * smp_wmb) into an empty slot, but two CPUs inserting into the same table
 * at once can race (same as any BPF array-map update without a lock):
 * serialise inserts, or use one table per CPU.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/types.h>
#include <linux/bpf.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>

#include "hash_simd_comp_core.h"

static bool expose_bench;
module_param(expose_bench, bool, 0444);
MODULE_PARM_DESC(expose_bench,
		 "Also register bpf_hash_simd_comp_scalar (in-kernel scalar baseline) "
		 "and bpf_hash_simd_comp_noguard (no kernel_fpu_begin; UNSAFE, "
		 "measurement with BPF_PROG_TEST_RUN only)");

__bpf_kfunc_start_defs();

/**
 * bpf_hash_simd_comp - d-ary cuckoo probe: compute d candidate slots and the
 * key signature with one AVX2 batch, compare the d slot signatures in
 * parallel, confirm with a full-key compare; INSERT also claims an empty
 * candidate or names a victim.
 * @key:       key bytes (>= 1)
 * @key__sz:   key length
 * @table:     slot array (BPF map value), see hash_simd_comp_defs.h
 * @table__sz: table size in bytes = N * slot_sz, N a power of two, <= 2^30
 * @arg:       HSC_ARG(d 1..7, op, kick, slot_sz)
 *
 * Return: slot index, or index | HSC_RET_NEW / HSC_RET_VICTIM (INSERT),
 *         -ENOENT (LOOKUP miss), -EINVAL (bad arguments).
 */
__bpf_kfunc int bpf_hash_simd_comp(const void *key, u32 key__sz, void *table,
				   u32 table__sz, u32 arg)
{
	return hsc_run_packed(key, key__sz, table, table__sz, arg,
			      HSC_MODE_SIMD);
}

__bpf_kfunc int bpf_hash_simd_comp_scalar(const void *key, u32 key__sz,
					  void *table, u32 table__sz, u32 arg)
{
	return hsc_run_packed(key, key__sz, table, table__sz, arg,
			      HSC_MODE_SCALAR);
}

__bpf_kfunc int bpf_hash_simd_comp_noguard(const void *key, u32 key__sz,
					   void *table, u32 table__sz, u32 arg)
{
	return hsc_run_packed(key, key__sz, table, table__sz, arg,
			      HSC_MODE_SIMD_NOGUARD);
}

__bpf_kfunc_end_defs();

BTF_KFUNCS_START(hsc_kfunc_ids)
BTF_ID_FLAGS(func, bpf_hash_simd_comp)
BTF_ID_FLAGS(func, bpf_hash_simd_comp_scalar)
BTF_ID_FLAGS(func, bpf_hash_simd_comp_noguard)
BTF_KFUNCS_END(hsc_kfunc_ids)

BTF_ID_LIST(hsc_bench_btf_ids)
BTF_ID(func, bpf_hash_simd_comp_scalar)
BTF_ID(func, bpf_hash_simd_comp_noguard)

/* One kfunc set per hook per module: the bench kfuncs are hidden here. */
static int hsc_kfunc_filter(const struct bpf_prog *prog, u32 kfunc_id)
{
	if (!expose_bench && (kfunc_id == hsc_bench_btf_ids[0] ||
			      kfunc_id == hsc_bench_btf_ids[1]))
		return -EACCES;
	return 0;
}

static const struct btf_kfunc_id_set hsc_kfunc_set = {
	.owner = THIS_MODULE,
	.set = &hsc_kfunc_ids,
	.filter = hsc_kfunc_filter,
};

static int __init hsc_init(void)
{
	int ret;

	if (!boot_cpu_has(X86_FEATURE_AVX2)) {
		pr_err("enetstl_hash_simd_comp: CPU has no AVX2\n");
		return -ENODEV;
	}
	ret = register_btf_kfunc_id_set(BPF_PROG_TYPE_XDP, &hsc_kfunc_set) ?:
	      register_btf_kfunc_id_set(BPF_PROG_TYPE_SCHED_CLS, &hsc_kfunc_set);
	if (ret) {
		pr_err("enetstl_hash_simd_comp: kfunc registration failed: %d\n",
		       ret);
		return ret;
	}
	pr_info("enetstl_hash_simd_comp: loaded (bench kfuncs %s)\n",
		expose_bench ? "EXPOSED" : "not exposed");
	return 0;
}

static void __exit hsc_exit(void)
{
	pr_info("enetstl_hash_simd_comp: unloaded\n");
}

module_init(hsc_init);
module_exit(hsc_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("eNetSTL hash_simd_comp kfunc (AVX2 multi-hash + parallel key compare, d-ary cuckoo probe)");
