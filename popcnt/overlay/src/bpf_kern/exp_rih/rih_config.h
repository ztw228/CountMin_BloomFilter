#pragma once

/*
 * Shared configuration for Wide-Bitmap Rank-Indexed Hashing (RIH) NF (exp_rih).
 * Evaluates bucket bitmap widths of 64, 256, 512, and 1024 bytes
 * (512, 2048, 4096, and 8192 logical slots).
 *
 * Uses eNetSTL's default seed (0xec5853) with top-bit extraction
 * (bit_pos = h >> (32 - shift)) so the relative position inside the bitmap
 * stays uniform (~62.7%) across all four bitmap widths.
 */

#define RIH_SEED 0xec5853U
#define RIH_MAX_BITMAP_BYTES 1024
#define RIH_MAX_BITMAP_WORDS (RIH_MAX_BITMAP_BYTES / sizeof(__u64))
#define RIH_MAX_ENTRIES 2048 /* Supports 25% occupancy at 8192-bit width (~17 KB/CPU) */
#define RIH_OCCUPANCY_PATTERN 0x1111111111111111ULL /* 16 set bits / u64 = 25% load */

struct rih_entry {
	__u32 fp;
	__u32 pkt_cnt;
};

struct rih_bucket {
	__u32 init;
	__u32 pad;
	__u64 bitmap[RIH_MAX_BITMAP_WORDS];
	struct rih_entry entries[RIH_MAX_ENTRIES];
};

static __always_inline __u32 rih_make_fp(__u32 h)
{
	return (h ^ 0x9e3779b9U) | 1U;
}

static __always_inline __u32 rih_swar_popcnt64(__u64 x)
{
	x = x - ((x >> 1) & 0x5555555555555555ULL);
	x = (x & 0x3333333333333333ULL) + ((x >> 2) & 0x3333333333333333ULL);
	x = (x + (x >> 4)) & 0x0f0f0f0f0f0f0f0fULL;
	return (__u32)((x * 0x0101010101010101ULL) >> 56);
}
