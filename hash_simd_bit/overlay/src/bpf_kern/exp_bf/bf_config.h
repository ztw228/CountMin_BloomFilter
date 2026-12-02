#pragma once

#define BF_BYTES 8192
#define BF_U64_WORDS (BF_BYTES / sizeof(__u64))
#define BF_BITS (BF_BYTES * 8)

static const __u32 bf_seeds[8] = {
	0xec5853, 0xec5859, 0xec5861, 0xec587f,
	0xec58a7, 0xec58b3, 0xec58c7, 0xec58d1,
};

struct bf_state {
	__u32 init;
	__u32 sink;
	__u64 words[BF_U64_WORDS];
};
