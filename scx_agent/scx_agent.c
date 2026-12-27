// SPDX-License-Identifier: GPL-2.0
/*
 * scx_agent loader — loads the agent-aware sched_ext scheduler, prints
 * dispatch statistics; unloading (Ctrl-C) restores the default class.
 */
#include <bpf/bpf.h>
#include <libgen.h>
#include <signal.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <unistd.h>
#include <scx/common.h>
#include "scx_agent.bpf.skel.h"

const char help_fmt[] =
"scx_agent: a sched_ext scheduler that schedules by AGENT.\n"
"\n"
"Tasks of SYS-class agents (kernel task_struct->acb->class) get a FIFO\n"
"DSQ preferred on a configurable share of dispatch slots; APP agents and\n"
"legacy tasks share a weighted vtime DSQ.\n"
"\n"
"Usage: %s [-f] [-b APP_CHARGE] [-i INTERVAL_SEC] [-v]\n"
"\n"
"  -f            FIFO mode for the APP pool (no vtime weighting)\n"
"  -b CHARGE     vtime multiple charged to APP/legacy vs SYS (default 10)\n"
"  -i SEC        stats interval (default 1)\n"
"  -v            libbpf debug\n"
"  -h            help\n";

static bool verbose;
static volatile int exit_req;

static int libbpf_print_fn(enum libbpf_print_level level, const char *format,
			   va_list args)
{
	if (level == LIBBPF_DEBUG && !verbose)
		return 0;
	return vfprintf(stderr, format, args);
}

static void sigint_handler(int sig)
{
	exit_req = 1;
}

/* stats map layout (scx_agent.bpf.c, BPF_MAP_TYPE_PERCPU_ARRAY, max_entries 4):
 * [0] direct-idle selects, [1] SYS enqueues, [2] no-ACB enqueues,
 * [3] attached-but-non-SYS enqueues. Callers must pass an array of at least
 * NR_STATS elements; read_stats fills every slot. */
#define NR_STATS 4

static void read_stats(struct scx_agent *skel, __u64 stats[NR_STATS])
{
	static __u64 buf[512];	/* percpu values for one key */
	int nr_cpus = libbpf_num_possible_cpus();
	u32 key;
	int cpu;

	if (nr_cpus > 512)
		nr_cpus = 512;

	for (key = 0; key < NR_STATS; key++) {
		stats[key] = 0;
		if (bpf_map_lookup_elem(bpf_map__fd(skel->maps.stats),
					&key, buf))
			continue;
		for (cpu = 0; cpu < nr_cpus; cpu++)
			stats[key] += buf[cpu];
	}
}

int main(int argc, char **argv)
{
	struct scx_agent *skel;
	struct bpf_link *link;
	__u64 stats[NR_STATS];
	__u32 opt;
	__u64 charge = 10;
	int interval = 1;
	__u64 ecode;

	libbpf_set_print(libbpf_print_fn);
	signal(SIGINT, sigint_handler);
	signal(SIGTERM, sigint_handler);
restart:
	optind = 1;
	skel = SCX_OPS_OPEN(acb_ops, scx_agent);

	while ((opt = getopt(argc, argv, "fb:i:vh")) != -1) {
		switch (opt) {
		case 'f':
			skel->rodata->fifo_mode = true;
			break;
		case 'b':
			charge = atoi(optarg);
			break;
		case 'i':
			interval = atoi(optarg);
			break;
		case 'v':
			verbose = true;
			break;
		default:
			fprintf(stderr, help_fmt, basename(argv[0]));
			return opt != 'h';
		}
	}
	if (charge < 1)
		charge = 1;
	skel->rodata->app_charge = charge;

	SCX_OPS_LOAD(skel, acb_ops, scx_agent, uei);
	link = SCX_OPS_ATTACH(skel, acb_ops, scx_agent);

	printf("[scx_agent] agent-aware scheduler loaded: APP agents charged %llux vtime vs SYS\n",
	       charge);
	fflush(stdout);

	while (!exit_req && !UEI_EXITED(skel, uei)) {
		read_stats(skel, stats);
		printf("[scx_agent] enq sys=%llu app=%llu legacy=%llu | direct-idle=%llu\n",
		       stats[1], stats[3], stats[2], stats[0]);
		fflush(stdout);
		sleep(interval);
	}

	bpf_link__destroy(link);
	ecode = UEI_REPORT(skel, uei);
	scx_agent__destroy(skel);
	if (UEI_ECODE_RESTART(ecode))
		goto restart;
	printf("[scx_agent] unloaded, default scheduler restored\n");
	return 0;
}
