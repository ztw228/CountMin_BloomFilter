#pragma once

/*
 * Fair, optimal pure-eBPF SWAR (SIMD Within A Register) popcnt reference
 * implementation, matching Linux kernel's software __sw_hweight32/64.
 */

static __always_inline __u32 swar_popcnt32(__u32 x)
{
	x = x - ((x >> 1) & 0x55555555U);
	x = (x & 0x33333333U) + ((x >> 2) & 0x33333333U);
	x = (x + (x >> 4)) & 0x0f0f0f0fU;
	return (x * 0x01010101U) >> 24;
}

static __always_inline __u32 swar_popcnt64(__u64 x)
{
	x = x - ((x >> 1) & 0x5555555555555555ULL);
	x = (x & 0x3333333333333333ULL) + ((x >> 2) & 0x3333333333333333ULL);
	x = (x + (x >> 4)) & 0x0f0f0f0f0f0f0f0fULL;
	return (__u32)((x * 0x0101010101010101ULL) >> 56);
}

static __always_inline __u64 popcnt_test_word(__u32 idx)
{
	__u64 z = ((__u64)idx + 1ULL) * 0x9e3779b97f4a7c15ULL;
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
	z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
	return z ^ (z >> 31);
}
