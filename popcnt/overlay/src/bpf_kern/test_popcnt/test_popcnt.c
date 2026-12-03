// SPDX-License-Identifier: GPL-2.0
// Layer 1 & 2 Unit Test for eNetSTL popcnt kfuncs:
//   - bpf_popcnt_u32
//   - bpf_popcnt_u64
//   - bpf_popcnt_mem
// Returns XDP_PASS (retval=2) if all 5 test groups pass; XDP_ABORTED (0) on failure.

#include "../vmlinux.h"
#include "../common.h"
#include "popcnt_swar.h"

char _license[] SEC("license") = "GPL";

PACKET_COUNT_MAP_DEFINE

extern __u32 bpf_popcnt_u32(__u32 val) __ksym;
extern __u32 bpf_popcnt_u64(__u64 val) __ksym;
extern int bpf_popcnt_mem(const void *mem, __u64 size__sz) __ksym;

#define TEST_BUF_BYTES 4096
#define TEST_BUF_WORDS (TEST_BUF_BYTES / sizeof(__u64))

struct popcnt_test_buf {
	__u64 words[TEST_BUF_WORDS];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct popcnt_test_buf);
	__uint(max_entries, 1);
} test_buf_map SEC(".maps");

static __noinline __u32 ref_popcnt_bytes(const __u64 *words, __u32 len)
{
	__u32 total = 0;
	__u32 n_words = len >> 3;
	__u32 rem = len & 7U;

	if (len > TEST_BUF_BYTES)
		return 0;

	for (__u32 i = 0; i < TEST_BUF_WORDS; i++) {
		if (i >= n_words)
			break;
		total += swar_popcnt64(words[i]);
	}
	if (rem > 0 && n_words < TEST_BUF_WORDS) {
		__u64 mask = (1ULL << (rem << 3)) - 1ULL;
		total += swar_popcnt64(words[n_words] & mask);
	}
	return total;
}

SEC("xdp")
int xdp_main(struct xdp_md *ctx)
{
	LATENCY_START_TIMESTAMP_DEFINE
	__u32 zero = 0;
	struct popcnt_test_buf *buf = bpf_map_lookup_elem(&test_buf_map, &zero);

	if (!buf)
		return XDP_ABORTED;

	/* Check 1: bpf_popcnt_u32 edge cases + cross-check with SWAR */
	const __u32 u32_cases[7] = {
		0x00000000U, 0x00000001U, 0x80000000U, 0xffffffffU,
		0x55555555U, 0xdeadbeefU, 0x12345678U,
	};
	const __u32 u32_expect[7] = { 0, 1, 1, 32, 16, 24, 13 };

#pragma clang loop unroll(full)
	for (int i = 0; i < 7; i++) {
		__u32 got = bpf_popcnt_u32(u32_cases[i]);
		if (got != u32_expect[i] || got != swar_popcnt32(u32_cases[i]))
			return XDP_ABORTED;
	}

	/* Check 2: bpf_popcnt_u64 edge cases + cross-check with SWAR */
	const __u64 u64_cases[7] = {
		0x0000000000000000ULL,
		0x0000000000000001ULL,
		0x8000000000000000ULL,
		0xffffffffffffffffULL,
		0x0123456789abcdefULL,
		0xaaaaaaaaaaaaaaaaULL,
		0xdeadbeefcafebabeULL,
	};
	const __u32 u64_expect[7] = { 0, 1, 1, 64, 32, 32, 46 };

#pragma clang loop unroll(full)
	for (int i = 0; i < 7; i++) {
		__u32 got = bpf_popcnt_u64(u64_cases[i]);
		if (got != u64_expect[i] || got != swar_popcnt64(u64_cases[i]))
			return XDP_ABORTED;
	}

	/* Check 3: bpf_popcnt_mem across all internal code paths & unaligned tails */
	for (__u32 i = 0; i < TEST_BUF_WORDS; i++)
		buf->words[i] = popcnt_test_word(i);

	const __u32 mem_sizes[13] = {
		0, 1, 3, 7, 8, 13, 32, 64, 100, 255, 256, 261, 4096,
	};

	for (int i = 0; i < 13; i++) {
		__u32 sz = mem_sizes[i];
		if (sz > TEST_BUF_BYTES)
			return XDP_ABORTED;
		int got = bpf_popcnt_mem(buf->words, sz);
		__u32 exp = ref_popcnt_bytes(buf->words, sz);
		if (got < 0 || (__u32)got != exp)
			return XDP_ABORTED;
	}

	/* Check 4: All-zeros & All-ones extreme 4096-byte bitmaps */
	for (__u32 i = 0; i < TEST_BUF_WORDS; i++)
		WRITE_ONCE(buf->words[i], 0ULL);
	if (bpf_popcnt_mem(buf->words, TEST_BUF_BYTES) != 0)
		return XDP_ABORTED;

	for (__u32 i = 0; i < TEST_BUF_WORDS; i++)
		WRITE_ONCE(buf->words[i], ~0ULL);
	if (bpf_popcnt_mem(buf->words, TEST_BUF_BYTES) != TEST_BUF_BYTES * 8)
		return XDP_ABORTED;

	/* Check 5: Mid-buffer unaligned sub-slice (257 bytes starting at offset 0) */
	for (__u32 i = 0; i < TEST_BUF_WORDS; i++)
		WRITE_ONCE(buf->words[i],
			   (i & 1) ? 0x0f0f0f0f0f0f0f0fULL :
				     0xf0f0f0f0f0f0f0f0ULL);
	if (bpf_popcnt_mem(buf->words, 1024) != 1024 * 4)
		return XDP_ABORTED;
	if (bpf_popcnt_mem(buf->words, 257) != 257 * 4)
		return XDP_ABORTED;

	PACKET_COUNT_MAP_UPDATE
	return XDP_PASS;
}
