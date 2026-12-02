// SPDX-License-Identifier: GPL-2.0
// Self-checking XDP unit test for eNetSTL bpf_hash_simd_bit_{set,test} kfuncs.
//
// Run inside QEMU VM (after insmod eNetSTL.ko):
//   sudo /mnt/bench_suite/bin/bench_xdp \
//        /mnt/enetstl/install/bpf_kern_objs/test_hash_simd_bit.o 1 1 0
//
// Expected result:
//   retval=2 (XDP_PASS) => ALL 5 functional, bit-exactness, and boundary tests PASSED!
//   retval=0 (XDP_ABORTED) => a check failed (inspect /sys/kernel/debug/tracing/trace_pipe).

#include "../vmlinux.h"
#include "../common.h"
#include "../xxhash.h"

char _license[] SEC("license") = "GPL";

PACKET_COUNT_MAP_DEFINE

#define BF_BYTES 1024
#define BF_U64_WORDS (BF_BYTES / sizeof(__u64))
#define BF_BITS (BF_BYTES * 8)

extern void bpf_hash_simd_bit_set(const struct pkt_5tuple *buf, void *mem,
				  u64 size__sz, u32 hash_num) __ksym;
extern int bpf_hash_simd_bit_test(const struct pkt_5tuple *buf, const void *mem,
				  u64 size__sz, u32 hash_num) __ksym;

static const __u32 test_seeds[8] = {
	0xec5853, 0xec5859, 0xec5861, 0xec587f,
	0xec58a7, 0xec58b3, 0xec58c7, 0xec58d1,
};

struct bf_bitmap {
	__u64 words[BF_U64_WORDS];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct bf_bitmap);
	__uint(max_entries, 1);
} test_bf_map SEC(".maps");

SEC("xdp")
int xdp_main(struct xdp_md *ctx)
{
	__u32 zero = 0;
	struct bf_bitmap *bm = bpf_map_lookup_elem(&test_bf_map, &zero);
	if (!bm)
		return XDP_ABORTED;

	/* Clear bitmap so repeated test/warmup runs stay deterministic */
	for (int i = 0; i < BF_U64_WORDS; i++)
		bm->words[i] = 0;

	struct pkt_5tuple pkt1 = {
		.src_ip = 0x0a000001,
		.dst_ip = 0x0a000002,
		.src_port = 12345,
		.dst_port = 80,
		.proto = IPPROTO_TCP,
	};
	struct pkt_5tuple pkt2 = {
		.src_ip = 0xc0a8010a,
		.dst_ip = 0xc0a801fe,
		.src_port = 54321,
		.dst_port = 443,
		.proto = IPPROTO_UDP,
	};

	/* Test 1: Empty bitmap must report MISS (0) */
	int r1 = bpf_hash_simd_bit_test(&pkt1, bm, sizeof(*bm), 8);
	if (r1 != 0) {
		bpf_printk("[FAIL] Test 1: empty bitmap expected 0, got %d\n", r1);
		return XDP_ABORTED;
	}

	/* Test 2: Insert pkt1 with k=8 hashes, then lookup pkt1 must HIT (1) */
	bpf_hash_simd_bit_set(&pkt1, bm, sizeof(*bm), 8);
	int r2 = bpf_hash_simd_bit_test(&pkt1, bm, sizeof(*bm), 8);
	if (r2 != 1) {
		bpf_printk("[FAIL] Test 2: inserted pkt1 expected 1, got %d\n", r2);
		return XDP_ABORTED;
	}

	/* Test 3: Uninserted pkt2 must MISS (0) */
	int r3 = bpf_hash_simd_bit_test(&pkt2, bm, sizeof(*bm), 8);
	if (r3 != 0) {
		bpf_printk("[FAIL] Test 3: uninserted pkt2 expected 0, got %d\n", r3);
		return XDP_ABORTED;
	}

	/* Test 4: Bit-for-bit consistency against pure-eBPF software xxh32() */
#pragma clang loop unroll(full)
	for (int i = 0; i < 8; i++) {
		__u32 h = xxh32(&pkt1, sizeof(pkt1), test_seeds[i]);
		__u32 bit_idx = h & (BF_BITS - 1);
		__u32 word_idx = (bit_idx >> 6) & (BF_U64_WORDS - 1);
		__u64 mask = 1ULL << (bit_idx & 63);
		if ((bm->words[word_idx] & mask) == 0) {
			bpf_printk("[FAIL] Test 4: hash[%d] bit %u not set!\n", i, bit_idx);
			return XDP_ABORTED;
		}
	}

	/* Test 5: Boundary / invalid argument safety checks */
	int r5a = bpf_hash_simd_bit_test(&pkt1, bm, sizeof(*bm), 0);
	int r5b = bpf_hash_simd_bit_test(&pkt1, bm, sizeof(*bm), 9);
	int r5c = bpf_hash_simd_bit_test(&pkt1, bm, 12, 4); /* non-power-of-two size */
	if (r5a != -EINVAL || r5b != -EINVAL || r5c != -EINVAL) {
		bpf_printk("[FAIL] Test 5: invalid args expected -EINVAL, got %d,%d,%d\n",
			   r5a, r5b, r5c);
		return XDP_ABORTED;
	}

	bpf_printk("[PASS] All 5 hash_simd_bit API tests PASSED!\n");

	LATENCY_START_TIMESTAMP_DEFINE
	PACKET_COUNT_MAP_UPDATE
	return XDP_PASS;
}
