// SPDX-License-Identifier: GPL-2.0
// Universal BPF_PROG_TEST_RUN benchmark runner for eNetSTL XDP programs.
// Works with any eBPF / eNetSTL / Kernel(LKM) .o file (exp1~exp8 & custom NFs).
//
// Usage:
//   ./bench_xdp <bpf_obj.o> [repeat=1000000] [trials=5] [live=0|1] [prog_name=xdp_main]

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifndef BPF_F_TEST_XDP_LIVE_FRAMES
#define BPF_F_TEST_XDP_LIVE_FRAMES (1U << 1)
#endif

struct pkt_count {
	uint64_t rx_count;
	uint64_t lat_count;
};

struct pkt_64b {
	struct ethhdr eth;
	struct iphdr iph;
	struct tcphdr tcph;
	uint8_t payload[10]; // 14 + 20 + 20 + 10 = 64 bytes
} __attribute__((packed));

static double now_sec(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static void init_packet(struct pkt_64b *pkt)
{
	memset(pkt, 0, sizeof(*pkt));
	pkt->eth.h_dest[0] = 0x52;
	pkt->eth.h_dest[1] = 0x54;
	pkt->eth.h_dest[5] = 0x01;
	pkt->eth.h_source[0] = 0x52;
	pkt->eth.h_source[1] = 0x54;
	pkt->eth.h_source[5] = 0x02;
	pkt->eth.h_proto = htons(ETH_P_IP);

	pkt->iph.version = 4;
	pkt->iph.ihl = 5;
	pkt->iph.tot_len = htons(sizeof(*pkt) - sizeof(pkt->eth));
	pkt->iph.id = htons(1234);
	pkt->iph.ttl = 64;
	pkt->iph.protocol = IPPROTO_TCP;
	pkt->iph.saddr = htonl(0x0a000001); // 10.0.0.1
	pkt->iph.daddr = htonl(0x0a000002); // 10.0.0.2

	pkt->tcph.source = htons(12345);
	pkt->tcph.dest = htons(80);
	pkt->tcph.doff = 5;
}

static uint64_t read_rx_count(int count_map_fd)
{
	if (count_map_fd < 0)
		return 0;
	uint32_t key = 0;
	struct pkt_count val = { 0, 0 };
	if (bpf_map_lookup_elem(count_map_fd, &key, &val) != 0)
		return 0;
	return val.rx_count;
}

int main(int argc, char **argv)
{
	if (argc < 2) {
		fprintf(stderr,
			"Usage: %s <bpf_obj.o> [repeat=1000000] [trials=5] [live=0|1] [prog_name=xdp_main]\n",
			argv[0]);
		return 1;
	}

	const char *obj_path = argv[1];
	uint32_t repeat = (argc >= 3) ? (uint32_t)strtoul(argv[2], NULL, 10) : 1000000;
	int trials = (argc >= 4) ? atoi(argv[3]) : 5;
	int live_mode = (argc >= 5) ? atoi(argv[4]) : 0;
	const char *target_prog_name = (argc >= 6) ? argv[5] : "xdp_main";

	if (trials < 1 || trials > 100) {
		fprintf(stderr, "ERROR: trials must be between 1 and 100\n");
		return 1;
	}

	struct bpf_object *obj = bpf_object__open_file(obj_path, NULL);
	if (!obj) {
		fprintf(stderr, "ERROR: failed to open BPF object '%s': %s\n",
			obj_path, strerror(errno));
		return 1;
	}

	// Disable map pinning so benchmark works without /sys/fs/bpf mounted
	// or stale pinned maps left by previous runs.
	struct bpf_map *map;
	bpf_object__for_each_map(map, obj) {
		bpf_map__set_pin_path(map, NULL);
	}

	// Locate target XDP program and disable autoload for unrelated programs
	// (important for exp6/exp8 .o files that also contain test_* programs).
	struct bpf_program *prog = bpf_object__find_program_by_name(obj, target_prog_name);
	if (!prog) {
		struct bpf_program *p;
		bpf_object__for_each_program(p, obj) {
			if (bpf_program__type(p) == BPF_PROG_TYPE_XDP) {
				prog = p;
				break;
			}
		}
	}
	if (!prog) {
		fprintf(stderr, "ERROR: no XDP program '%s' found in '%s'\n",
			target_prog_name, obj_path);
		bpf_object__close(obj);
		return 1;
	}

	{
		struct bpf_program *p;
		bpf_object__for_each_program(p, obj) {
			bpf_program__set_autoload(p, p == prog);
		}
	}

	int err = bpf_object__load(obj);
	if (err) {
		fprintf(stderr, "ERROR: failed to load BPF object '%s': %s (%d)\n",
			obj_path, strerror(-err), err);
		bpf_object__close(obj);
		return 1;
	}

	int prog_fd = bpf_program__fd(prog);
	int count_map_fd = -1;
	struct bpf_map *cmap = bpf_object__find_map_by_name(obj, "count_map");
	if (cmap)
		count_map_fd = bpf_map__fd(cmap);

	struct pkt_64b pkt;
	init_packet(&pkt);
	uint8_t out_buf[128];

	// Warmup (also triggers lazy init such as Skip-list / Time-wheel init)
	{
		LIBBPF_OPTS(bpf_test_run_opts, wopts,
			.data_in = &pkt,
			.data_size_in = sizeof(pkt),
			.data_out = live_mode ? NULL : out_buf,
			.data_size_out = live_mode ? 0 : sizeof(out_buf),
			.repeat = 10000,
			.flags = live_mode ? BPF_F_TEST_XDP_LIVE_FRAMES : 0,
			.batch_size = live_mode ? 64 : 0,
		);
		err = bpf_prog_test_run_opts(prog_fd, &wopts);
		if (err) {
			fprintf(stderr, "ERROR: warmup bpf_prog_test_run_opts failed: %s (%d)\n",
				strerror(-err), err);
			bpf_object__close(obj);
			return 1;
		}
	}

	double ns_arr[100];
	double mpps_arr[100];
	uint32_t last_retval = 0;

	printf("=== Benchmark: %s [%s] (repeat=%u, trials=%d, mode=%s) ===\n",
	       obj_path, bpf_program__name(prog), repeat, trials,
	       live_mode ? "XDP_LIVE_FRAMES" : "STANDARD");

	for (int t = 0; t < trials; t++) {
		uint64_t rx_before = read_rx_count(count_map_fd);

		LIBBPF_OPTS(bpf_test_run_opts, topts,
			.data_in = &pkt,
			.data_size_in = sizeof(pkt),
			.data_out = live_mode ? NULL : out_buf,
			.data_size_out = live_mode ? 0 : sizeof(out_buf),
			.repeat = repeat,
			.flags = live_mode ? BPF_F_TEST_XDP_LIVE_FRAMES : 0,
			.batch_size = live_mode ? 64 : 0,
		);

		double t0 = now_sec();
		err = bpf_prog_test_run_opts(prog_fd, &topts);
		double t1 = now_sec();
		if (err) {
			fprintf(stderr, "ERROR: trial %d failed: %s (%d)\n",
				t + 1, strerror(-err), err);
			bpf_object__close(obj);
			return 1;
		}

		uint64_t rx_after = read_rx_count(count_map_fd);
		uint64_t rx_delta = rx_after - rx_before;
		double wall_ns = (t1 - t0) * 1e9 / (double)repeat;
		double kern_ns = live_mode ? wall_ns : (double)topts.duration;
		double mpps = (kern_ns > 0.0) ? (1000.0 / kern_ns) : 0.0;

		ns_arr[t] = kern_ns;
		mpps_arr[t] = mpps;
		last_retval = topts.retval;

		printf("  Trial %d: kern_avg=%.2f ns/pkt | wall_avg=%.2f ns/pkt | est=%.2f Mpps | rx_delta=%llu (retval=%u)\n",
		       t + 1, kern_ns, wall_ns, mpps,
		       (unsigned long long)rx_delta, topts.retval);

		if (count_map_fd >= 0 && rx_delta != repeat) {
			fprintf(stderr,
				"  [WARN] rx_delta (%llu) != repeat (%u): packet may have dropped early!\n",
				(unsigned long long)rx_delta, repeat);
		}
	}

	double sum_ns = 0.0, sum_mpps = 0.0;
	for (int t = 0; t < trials; t++) {
		sum_ns += ns_arr[t];
		sum_mpps += mpps_arr[t];
	}
	double mean_ns = sum_ns / trials;
	double mean_mpps = sum_mpps / trials;

	double var_ns = 0.0, var_mpps = 0.0;
	for (int t = 0; t < trials; t++) {
		var_ns += (ns_arr[t] - mean_ns) * (ns_arr[t] - mean_ns);
		var_mpps += (mpps_arr[t] - mean_mpps) * (mpps_arr[t] - mean_mpps);
	}
	double std_ns = (trials > 1) ? sqrt(var_ns / (trials - 1)) : 0.0;
	double std_mpps = (trials > 1) ? sqrt(var_mpps / (trials - 1)) : 0.0;

	printf("SUMMARY,%s,%s,%.2f,%.2f,%.2f,%.2f,%u\n",
	       obj_path, live_mode ? "live" : "std",
	       mean_ns, std_ns, mean_mpps, std_mpps, last_retval);
	printf("=> Mean: %.2f +/- %.2f ns/pkt | %.2f +/- %.2f Mpps\n\n",
	       mean_ns, std_ns, mean_mpps, std_mpps);

	bpf_object__close(obj);
	return 0;
}

