// Userspace equivalence check for the LRU flow cache NF:
// scalar path (= ebpf_lru.c) vs SIMD path (= enetstl_lru.c / lru_lkm_common.h:
// find_u16_avx lookup + reduce_min_u32 eviction) must produce identical
// hit/miss counts AND identical table contents, for every way count.
// Build: gcc -O2 -mavx2 -mbmi -o sim_lru tools/sim_lru_userspace.c
#include <immintrin.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
#define unlikely(x) __builtin_expect(!!(x), 0)
#define REDUCE_SIMD_USERSPACE_TEST
#include "../overlay/src/LKMs/eNetSTL/ext_reduce_simd.h"

/* copied from eNetSTL src/LKMs/eNetSTL/cmp_alg.h (upstream 1399664) */
static inline u32 find_u16_avx(const u16 *arr, u16 val)
{
	__m256i cmp = _mm256_cmpeq_epi16(_mm256_loadu_si256((const __m256i_u *)arr),
					 _mm256_set1_epi16(val));
	return __tzcnt_u32((u32)_mm256_movemask_epi8(cmp)) >> 1;
}

#define SETS 64
#define MAXW 64
struct lru_set { u16 tags[MAXW]; u32 ts[MAXW]; };
struct lru_table { u32 clock, hits, misses, pad; struct lru_set sets[SETS]; };

static u32 hash(u32 x) /* stand-in for xxh32(5-tuple, seed) */
{
	x ^= x >> 16; x *= 0x7feb352dU; x ^= x >> 15; x *= 0x846ca68bU; x ^= x >> 16;
	return x;
}

static void step_scalar(struct lru_table *t, u32 W, u32 mask)
{
	u32 clk = ++t->clock, h = hash(0xec5853U ^ (clk & mask));
	struct lru_set *s = &t->sets[h & (SETS - 1)];
	u16 tag = (u16)(h >> 16) | 1U;
	u32 way = W;
	for (u32 i = 0; i < W; i++) if (s->tags[i] == tag) { way = i; break; }
	if (way < W) { s->ts[way] = clk; t->hits++; return; }
	u32 best = s->ts[0], idx = 0;
	for (u32 i = 1; i < W; i++) if (s->ts[i] < best) { best = s->ts[i]; idx = i; }
	s->tags[idx] = tag; s->ts[idx] = clk; t->misses++;
}

static void step_simd(struct lru_table *t, u32 W, u32 mask)
{
	u32 clk = ++t->clock, h = hash(0xec5853U ^ (clk & mask));
	struct lru_set *s = &t->sets[h & (SETS - 1)];
	u16 tag = (u16)(h >> 16) | 1U;
	u32 way = W;
	for (u32 c = 0; c < (W + 15) / 16; c++) {
		u32 j = find_u16_avx(&s->tags[c * 16], tag);
		if (j < 16 && c * 16 + j < W) { way = c * 16 + j; break; }
	}
	if (way < W) { s->ts[way] = clk; t->hits++; return; }
	u32 idx = (u32)(reduce_min_u32(s->ts, W) >> 32);
	s->tags[idx] = tag; s->ts[idx] = clk; t->misses++;
}

static struct lru_table A, B;

int main(void)
{
	u32 ways[] = { 8, 16, 32, 64 };
	u32 masks[] = { 0xffffffffU, 0x3ffU, 0xfffU, 0x7fffU };
	int bad = 0;
	for (int wi = 0; wi < 4; wi++)
		for (int mi = 0; mi < 4; mi++) {
			memset(&A, 0, sizeof(A)); memset(&B, 0, sizeof(B));
			for (int k = 0; k < 2000000; k++) {
				step_scalar(&A, ways[wi], masks[mi]);
				step_simd(&B, ways[wi], masks[mi]);
			}
			int same = !memcmp(&A, &B, sizeof(A));
			bad += !same;
			printf("W=%2u mask=%#10x  hits=%7u misses=%7u  hit%%=%5.1f  %s\n", ways[wi], masks[mi],
			       A.hits, A.misses, 100.0 * A.hits / (A.hits + A.misses),
			       same ? "IDENTICAL" : "MISMATCH");
		}
	return bad;
}
