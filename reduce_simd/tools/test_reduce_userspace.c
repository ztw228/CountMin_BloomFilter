// Userspace correctness + quick speed check for ext_reduce_simd.h
// Build: gcc -O2 -mavx2 -mbmi -o test_reduce tools/test_reduce_userspace.c
//   (or clang with the same flags). Needs an AVX2 CPU.
#include <immintrin.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

typedef uint32_t u32;
typedef uint64_t u64;
#define unlikely(x) __builtin_expect(!!(x), 0)
#define REDUCE_SIMD_USERSPACE_TEST
#include "../overlay/src/LKMs/eNetSTL/ext_reduce_simd.h"

static u32 rng = 2463534242u;
static u32 xs(void) { rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5; return rng; }

static u64 ref(const u32 *a, u32 n, int is_max)
{
	u32 b = a[0], idx = 0;
	for (u32 i = 1; i < n; i++)
		if (is_max ? a[i] > b : a[i] < b) { b = a[i]; idx = i; }
	return ((u64)idx << 32) | b;
}

static u32 buf[REDUCE_SIMD_MAX_ELEMS + 8];

static int check(u32 n, int is_max, const char *what)
{
	u64 got = is_max ? reduce_max_u32(buf, n) : reduce_min_u32(buf, n);
	u64 exp = ref(buf, n, is_max);
	if (got != exp) {
		printf("FAIL %s n=%u %s: got idx=%u val=%#x, exp idx=%u val=%#x\n", what, n,
		       is_max ? "max" : "min", (u32)(got >> 32), (u32)got,
		       (u32)(exp >> 32), (u32)exp);
		return 1;
	}
	return 0;
}

int main(void)
{
	int fails = 0;
	long cases = 0;

	/* 1. every n in [1, 1024] x several value distributions x min/max */
	for (u32 n = 1; n <= REDUCE_SIMD_MAX_ELEMS; n++) {
		for (int dist = 0; dist < 6; dist++) {
			for (u32 i = 0; i < n; i++) {
				switch (dist) {
				case 0: buf[i] = xs(); break;                 /* full range, high bit set often */
				case 1: buf[i] = xs() & 0xF; break;           /* many duplicates */
				case 2: buf[i] = 7; break;                    /* all equal -> idx 0 */
				case 3: buf[i] = i; break;                    /* ascending */
				case 4: buf[i] = n - i; break;                /* descending */
				case 5: buf[i] = (i & 1) ? 0x80000000u : 0x7fffffffu; break; /* unsigned trap */
				}
			}
			for (int is_max = 0; is_max < 2; is_max++) {
				fails += check(n, is_max, "dist");
				cases++;
			}
		}
		/* extreme placed at every position class: first, last, inside a vector, in the tail */
		u32 pos[4] = { 0, n - 1, n / 2, n >= 8 ? (n & ~7u) : 0 };
		for (int p = 0; p < 4; p++) {
			if (pos[p] >= n) continue;
			for (u32 i = 0; i < n; i++) buf[i] = 1000 + (xs() % 1000);
			buf[pos[p]] = 0;
			fails += check(n, 0, "minpos");
			buf[pos[p]] = 0xffffffffu;
			fails += check(n, 1, "maxpos");
			cases += 2;
		}
	}

	/* 2. invalid input */
	if (reduce_min_u32(buf, 0) != REDUCE_SIMD_ERR) { puts("FAIL n=0"); fails++; }
	if (reduce_min_u32(NULL, 8) != REDUCE_SIMD_ERR) { puts("FAIL NULL"); fails++; }
	if (reduce_min_u32(buf, REDUCE_SIMD_MAX_ELEMS + 1) != REDUCE_SIMD_ERR) { puts("FAIL too big"); fails++; }
	if (reduce_min_u32_bytes(buf, 6) != REDUCE_SIMD_ERR) { puts("FAIL size%4"); fails++; }
	if (reduce_min_u32_bytes(buf, 32) != reduce_min_u32(buf, 8)) { puts("FAIL bytes front end"); fails++; }
	cases += 5;

	printf("correctness: %ld cases, %d failures\n", cases, fails);

	/* 3. rough speed: SIMD vs scalar one-pass, min placed at the LAST index (worst case for pass 2) */
	u32 sizes[] = { 8, 16, 32, 64, 128, 256, 1024 };
	for (unsigned s = 0; s < sizeof(sizes) / sizeof(sizes[0]); s++) {
		u32 n = sizes[s];
		for (u32 i = 0; i < n; i++) buf[i] = 1 + (xs() >> 1);
		buf[n - 1] = 0;
		const int iters = 2000000;
		volatile u64 sink = 0;
		struct timespec t0, t1;
		clock_gettime(CLOCK_MONOTONIC, &t0);
		for (int k = 0; k < iters; k++) { __asm__ volatile("" : : "r"(buf) : "memory"); sink += reduce_min_u32(buf, n); }
		clock_gettime(CLOCK_MONOTONIC, &t1);
		double simd = ((t1.tv_sec - t0.tv_sec) * 1e9 + (t1.tv_nsec - t0.tv_nsec)) / iters;
		clock_gettime(CLOCK_MONOTONIC, &t0);
		for (int k = 0; k < iters; k++) { __asm__ volatile("" : : "r"(buf) : "memory"); sink += ref(buf, n, 0); }
		clock_gettime(CLOCK_MONOTONIC, &t1);
		double scal = ((t1.tv_sec - t0.tv_sec) * 1e9 + (t1.tv_nsec - t0.tv_nsec)) / iters;
		printf("n=%4u  simd %6.2f ns  scalar %7.2f ns  (%.2fx)\n", n, simd, scal, scal / simd);
	}
	return fails ? 1 : 0;
}
