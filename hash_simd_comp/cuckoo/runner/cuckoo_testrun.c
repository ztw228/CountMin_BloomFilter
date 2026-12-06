// SPDX-License-Identifier: GPL-2.0
/*
 * cuckoo_testrun - correctness and lookup throughput of the d-ary cuckoo NF
 * variants for ONE configuration (D, LG, load), using BPF_PROG_TEST_RUN.
 *
 * usage: cuckoo_testrun --objdir DIR --d D --lg LG --load PERMILLE
 *          --outdir DIR [--variants ebpf,kern,enetstl,noguard,noop]
 *          [--rounds 30] [--repeat 1000000] [--cpu 1] [--seed 1]
 *          [--fresh 1048576]
 *
 * Objects: DIR/cuckoo_<variant>_d<D>_l<LG>.bpf.o
 *
 * Phase 1 - correctness, per variant (n = load * 2^LG member keys):
 *   a) clear table; insert members 0..n-1 through the NF (cuckoo walks
 *      inside BPF). The table must be byte-identical to a user-space
 *      reference built with hsc_run(SCALAR) and the same kick sequence;
 *      inserts / kicks / dropped / new_slots must equal the reference.
 *   b) look up all members: hits == n - dropped, values correct
 *   c) look up `fresh` never-inserted keys: hits must be 0
 * Phase 2 - throughput on the reference table, workloads
 *     hit   100% lookups of member keys
 *     miss  100% lookups of fresh keys
 *   variants x workloads in a fresh random order every round.
 *
 * Outputs (appended): OUTDIR/correctness.csv, OUTDIR/bench.csv
 */
#define _GNU_SOURCE
#include <errno.h>
#include <getopt.h>
#include <math.h>
#include <sched.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <linux/types.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#define BLOOM_INLINE static inline __attribute__((always_inline))
#include "hash_simd_comp_core.h"
#include "../../nf/bloom_nf_shared.h"
#include "../cuckoo_nf_shared.h"

#define MAX_VARIANTS 5

struct variant {
	const char *name;
	struct bpf_object *obj;
	int prog_fd;
	int bss_fd;
};

static const struct { const char *name; __u32 members; } workloads[] = {
	{ "hit", 1 },
	{ "miss", 0 },
};
#define N_WORKLOADS 2

static struct variant variants[MAX_VARIANTS];
static int n_variants;
static __u8 pkt[64];

static void die(const char *msg)
{
	perror(msg);
	exit(1);
}

static double now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
	return ts.tv_sec * 1e9 + ts.tv_nsec;
}

/* same 64-byte packet as bloom_testrun */
static void build_packet(void)
{
	struct ethhdr *eth = (void *)pkt;
	struct iphdr *ip = (void *)(eth + 1);
	struct udphdr *udp = (void *)(ip + 1);

	memset(pkt, 0, sizeof(pkt));
	memcpy(eth->h_dest, "\x02\x00\x00\x00\x00\x02", 6);
	memcpy(eth->h_source, "\x02\x00\x00\x00\x00\x01", 6);
	eth->h_proto = htons(ETH_P_IP);
	ip->version = 4;
	ip->ihl = 5;
	ip->ttl = 64;
	ip->protocol = IPPROTO_UDP;
	ip->tot_len = htons(sizeof(pkt) - sizeof(*eth));
	ip->saddr = inet_addr("10.0.0.1");
	ip->daddr = inet_addr("10.0.0.2");
	udp->source = htons(1234);
	udp->dest = htons(80);
	udp->len = htons(sizeof(pkt) - sizeof(*eth) - sizeof(*ip));
}

static void packet_key(struct bloom_key *k)
{
	struct iphdr *ip = (void *)(pkt + sizeof(struct ethhdr));
	__be16 *ports = (void *)(ip + 1);

	memset(k, 0, sizeof(*k));
	k->src_ip = ip->saddr;
	k->dst_ip = ip->daddr;
	k->src_port = ports[0];
	k->dst_port = ports[1];
	k->proto = ip->protocol;
}

struct ref_stats {
	__u64 kick_ctr, kicks, dropped, new_slots, errors;
};

/*
 * Reference cuckoo walk, step for step the same as walk_step() in the NF,
 * using the user-space build of the API (scalar mode, validated against the
 * naive model and the AVX2 path by test_hash_simd_comp).
 */
static void ref_insert(__u8 *t, __u32 tb, __u32 d, const struct bloom_key *key,
		       __u32 val, struct ref_stats *rs)
{
	struct bloom_key cur = *key, ev;
	__u32 cur_val = val;

	for (int n = 0; n < CK_MAX_KICKS; n++) {
		__u32 kick = ck_kick(rs->kick_ctr);
		int r = hsc_run(&cur, CK_KEY_LEN, t, tb, d, HSC_OP_INSERT, kick,
				CK_SLOT_SZ, HSC_MODE_SCALAR);
		struct ck_slot *s;

		if (r < 0) {
			rs->errors++;
			return;
		}
		s = (struct ck_slot *)(t + (size_t)HSC_RET_IDX(r) * CK_SLOT_SZ);
		if (!(r & HSC_RET_VICTIM)) {
			s->val = cur_val;
			if (n == 0 && (r & HSC_RET_NEW))
				rs->new_slots++;
			return;
		}
		rs->kick_ctr++;
		rs->kicks++;
		ev = s->key;
		__u32 ev_val = s->val;
		s->sig = HSC_EMPTY_SIG;
		int r2 = hsc_run(&cur, CK_KEY_LEN, t, tb, d, HSC_OP_INSERT, kick,
				 CK_SLOT_SZ, HSC_MODE_SCALAR);
		if (r2 != (int)(HSC_RET_IDX(r) | HSC_RET_NEW)) {
			rs->errors++;
			return;
		}
		s->val = cur_val;
		cur = ev;
		cur_val = ev_val;
	}
	rs->dropped++;
}

static void get_state(struct variant *v, struct ck_state *s)
{
	__u32 zero = 0;

	if (bpf_map_lookup_elem(v->bss_fd, &zero, s))
		die("bss lookup");
}

static void put_state(struct variant *v, const struct ck_state *s)
{
	__u32 zero = 0;

	if (bpf_map_update_elem(v->bss_fd, &zero, s, 0))
		die("bss update");
}

static double run(struct variant *v, __u32 repeat, __u32 *kern_ns)
{
	LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = pkt,
		    .data_size_in = sizeof(pkt), .repeat = repeat);
	double t0 = now_ns();

	if (bpf_prog_test_run_opts(v->prog_fd, &opts))
		die("bpf_prog_test_run_opts");
	if (kern_ns)
		*kern_ns = opts.duration;
	return (now_ns() - t0) / repeat;
}

static void run_many(struct variant *v, __u64 total)
{
	while (total) {
		__u32 r = total > (1u << 22) ? (1u << 22) : (__u32)total;

		run(v, r, NULL);
		total -= r;
	}
}

static FILE *open_csv(const char *dir, const char *name, const char *header)
{
	char path[4096];
	struct stat sb;
	bool fresh;
	FILE *f;

	snprintf(path, sizeof(path), "%s/%s", dir, name);
	fresh = stat(path, &sb) != 0 || sb.st_size == 0;
	f = fopen(path, "a");
	if (!f)
		die(path);
	if (fresh)
		fprintf(f, "%s\n", header);
	return f;
}

static uint64_t rng = 1;
static uint64_t rnd(void)
{
	rng ^= rng << 13;
	rng ^= rng >> 7;
	rng ^= rng << 17;
	return rng;
}

int main(int argc, char **argv)
{
	const char *objdir = NULL, *outdir = NULL;
	char variant_list[256] = "ebpf,kern,enetstl,noguard,noop";
	int d = 0, lg = -1, load_pm = 400, rounds = 30, cpu = 1;
	__u32 repeat = 1000000, n_fresh = 1u << 20;
	static const struct option lo[] = {
		{ "objdir", 1, 0, 'o' },   { "d", 1, 0, 'd' },
		{ "lg", 1, 0, 'l' },       { "load", 1, 0, 'L' },
		{ "outdir", 1, 0, 'O' },   { "variants", 1, 0, 'v' },
		{ "rounds", 1, 0, 'r' },   { "repeat", 1, 0, 'R' },
		{ "cpu", 1, 0, 'c' },      { "seed", 1, 0, 's' },
		{ "fresh", 1, 0, 'f' },    { 0 }
	};
	int opt;

	while ((opt = getopt_long(argc, argv, "", lo, NULL)) != -1) {
		switch (opt) {
		case 'o': objdir = optarg; break;
		case 'd': d = atoi(optarg); break;
		case 'l': lg = atoi(optarg); break;
		case 'L': load_pm = atoi(optarg); break;
		case 'O': outdir = optarg; break;
		case 'v': snprintf(variant_list, sizeof(variant_list), "%s", optarg); break;
		case 'r': rounds = atoi(optarg); break;
		case 'R': repeat = strtoul(optarg, NULL, 0); break;
		case 'c': cpu = atoi(optarg); break;
		case 's': rng = strtoull(optarg, NULL, 0) | 1; break;
		case 'f': n_fresh = strtoul(optarg, NULL, 0); break;
		default: return 2;
		}
	}
	if (!objdir || !outdir || d < 1 || d > HSC_MAX_D || lg < 1 || lg > 22 ||
	    load_pm < 1 || load_pm > 1000) {
		fprintf(stderr, "usage: see source header\n");
		return 2;
	}

	cpu_set_t set;
	CPU_ZERO(&set);
	CPU_SET(cpu, &set);
	if (sched_setaffinity(0, sizeof(set), &set))
		die("sched_setaffinity");

	build_packet();
	libbpf_set_print(NULL);

	const __u32 nslots = 1u << lg, tb = nslots * CK_SLOT_SZ;
	const __u32 n = (__u32)((__u64)nslots * load_pm / 1000);

	LIBBPF_OPTS(bpf_map_create_opts, mopts, .map_flags = BPF_F_MMAPABLE);
	int map_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, "ck_table", 4, tb, 1,
				    &mopts);
	if (map_fd < 0)
		die("bpf_map_create");
	size_t map_len = ((size_t)tb + 4095) & ~(size_t)4095;
	__u8 *tbl = mmap(NULL, map_len, PROT_READ | PROT_WRITE, MAP_SHARED,
			 map_fd, 0);
	if (tbl == MAP_FAILED)
		die("mmap table");

	for (char *tok = strtok(variant_list, ","); tok; tok = strtok(NULL, ",")) {
		struct variant *v = &variants[n_variants];
		char path[4096];
		struct bpf_map *map;

		if (n_variants == MAX_VARIANTS)
			break;
		v->name = strdup(tok);
		snprintf(path, sizeof(path), "%s/cuckoo_%s_d%d_l%d.bpf.o", objdir,
			 tok, d, lg);
		v->obj = bpf_object__open_file(path, NULL);
		if (!v->obj)
			die(path);
		map = bpf_object__find_map_by_name(v->obj, "ck_table");
		if (!map || bpf_map__reuse_fd(map, map_fd))
			die("reuse table map");
		if (bpf_object__load(v->obj)) {
			fprintf(stderr, "load %s failed (module loaded with expose_bench=1?)\n",
				path);
			return 1;
		}
		v->prog_fd = bpf_program__fd(
			bpf_object__find_program_by_name(v->obj, "xdp_cuckoo"));
		v->bss_fd = -1;
		bpf_object__for_each_map(map, v->obj) {
			const char *mn = bpf_map__name(map);
			size_t l = strlen(mn);

			if (l >= 4 && !strcmp(mn + l - 4, ".bss"))
				v->bss_fd = bpf_map__fd(map);
		}
		if (v->prog_fd < 0 || v->bss_fd < 0)
			die("prog/bss fd");
		n_variants++;
	}

	/* reference table */
	__u8 *ref = calloc(1, tb);
	struct ref_stats rs = { 0 };
	struct bloom_key base, key;

	packet_key(&base);
	for (__u32 i = 0; i < n; i++) {
		key = base;
		bloom_member_key(&key, i);
		ref_insert(ref, tb, d, &key, i, &rs);
	}
	__u64 occupied = 0;
	for (__u32 i = 0; i < nslots; i++)
		occupied += ((struct ck_slot *)(ref + (size_t)i * CK_SLOT_SZ))->sig != 0;
	fprintf(stderr, "[ref] d=%d slots=2^%d n=%u kicks=%llu dropped=%llu occupied=%llu\n",
		d, lg, n, (unsigned long long)rs.kicks,
		(unsigned long long)rs.dropped, (unsigned long long)occupied);

	FILE *f = open_csv(outdir, "correctness.csv",
			   "d,lg,slots,load_pm,n,variant,inserts,kicks,ref_kicks,"
			   "dropped,ref_dropped,new_slots,ref_new_slots,errors,"
			   "table_equal_ref,member_lookups,member_hits,bad_val,"
			   "fresh_lookups,fresh_hits,ok");
	int all_ok = 1;

	for (int vi = 0; vi < n_variants; vi++) {
		struct variant *v = &variants[vi];
		struct ck_state s, si;

		if (!strcmp(v->name, "noop"))
			continue;
		memset(tbl, 0, tb);
		memset(&s, 0, sizeof(s));
		s.mode = CK_MODE_INSERT;
		s.n_members = n;
		put_state(v, &s);
		run_many(v, n);
		get_state(v, &si);
		bool equal = memcmp(tbl, ref, tb) == 0;

		memset(&s, 0, sizeof(s));
		s.mode = CK_MODE_LOOKUP;
		s.query_members = 1;
		s.n_members = n;
		put_state(v, &s);
		run_many(v, n);
		struct ck_state sm;
		get_state(v, &sm);

		memset(&s, 0, sizeof(s));
		s.mode = CK_MODE_LOOKUP;
		s.n_members = n;
		put_state(v, &s);
		run_many(v, n_fresh);
		struct ck_state sf;
		get_state(v, &sf);

		__u64 errs = si.errors + sm.errors + sf.errors;
		int ok = equal && si.inserts == n && si.kicks == rs.kicks &&
			 si.dropped == rs.dropped && si.new_slots == rs.new_slots &&
			 errs == 0 && sm.hits == n - rs.dropped && sm.bad_val == 0 &&
			 sf.hits == 0 && memcmp(tbl, ref, tb) == 0;
		all_ok &= ok;
		fprintf(f, "%d,%d,%u,%d,%u,%s,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu,"
			   "%d,%llu,%llu,%llu,%llu,%llu,%d\n",
			d, lg, nslots, load_pm, n, v->name,
			(unsigned long long)si.inserts, (unsigned long long)si.kicks,
			(unsigned long long)rs.kicks, (unsigned long long)si.dropped,
			(unsigned long long)rs.dropped,
			(unsigned long long)si.new_slots,
			(unsigned long long)rs.new_slots, (unsigned long long)errs,
			equal, (unsigned long long)sm.lookups,
			(unsigned long long)sm.hits, (unsigned long long)sm.bad_val,
			(unsigned long long)sf.lookups, (unsigned long long)sf.hits,
			ok);
		fflush(f);
		fprintf(stderr,
			"[correct] d=%d 2^%d load=%d %-8s table_equal=%d kicks=%llu/%llu "
			"dropped=%llu/%llu hits=%llu/%u fresh_hits=%llu err=%llu -> %s\n",
			d, lg, load_pm, v->name, equal, (unsigned long long)si.kicks,
			(unsigned long long)rs.kicks, (unsigned long long)si.dropped,
			(unsigned long long)rs.dropped, (unsigned long long)sm.hits, n,
			(unsigned long long)sf.hits, (unsigned long long)errs,
			ok ? "OK" : "FAIL");
	}
	fclose(f);
	if (!all_ok) {
		fprintf(stderr, "correctness FAILED: no benchmark\n");
		return 1;
	}

	/* phase 2 */
	memcpy(tbl, ref, tb);
	FILE *bf = open_csv(outdir, "bench.csv",
			    "d,lg,load_pm,n,round,slot,workload,variant,repeat,"
			    "ns_per_pkt_wall,ns_per_pkt_kernel,lookups,hits,"
			    "bad_val,errors");
	const int slots = n_variants * N_WORKLOADS;
	int order[MAX_VARIANTS * N_WORKLOADS];

	for (int vi = 0; vi < n_variants; vi++) {
		struct ck_state s = { .mode = CK_MODE_LOOKUP, .n_members = n };

		put_state(&variants[vi], &s);
		run(&variants[vi], repeat, NULL);
	}
	for (int r = 0; r < rounds; r++) {
		for (int i = 0; i < slots; i++)
			order[i] = i;
		for (int i = slots - 1; i > 0; i--) {
			int j = rnd() % (i + 1), t = order[i];

			order[i] = order[j];
			order[j] = t;
		}
		for (int sl = 0; sl < slots; sl++) {
			struct variant *v = &variants[order[sl] % n_variants];
			int w = order[sl] / n_variants;
			struct ck_state s;
			__u32 kns;
			double ns;

			get_state(v, &s); /* keep ctr: fresh keys stay fresh */
			s.mode = CK_MODE_LOOKUP;
			s.query_members = workloads[w].members;
			s.n_members = n;
			s.lookups = s.hits = s.bad_val = s.errors = 0;
			put_state(v, &s);
			ns = run(v, repeat, &kns);
			get_state(v, &s);
			fprintf(bf, "%d,%d,%d,%u,%d,%d,%s,%s,%u,%.4f,%u,%llu,%llu,%llu,%llu\n",
				d, lg, load_pm, n, r, sl, workloads[w].name, v->name,
				repeat, ns, kns, (unsigned long long)s.lookups,
				(unsigned long long)s.hits,
				(unsigned long long)s.bad_val,
				(unsigned long long)s.errors);
		}
		fflush(bf);
	}
	fclose(bf);
	bool unchanged = memcmp(tbl, ref, tb) == 0;
	fprintf(stderr, "[bench] d=%d 2^%d load=%d done; table unchanged: %s\n", d,
		lg, load_pm, unchanged ? "yes" : "NO");

	for (int vi = 0; vi < n_variants; vi++)
		bpf_object__close(variants[vi].obj);
	munmap(tbl, map_len);
	close(map_fd);
	free(ref);
	return unchanged ? 0 : 1;
}
