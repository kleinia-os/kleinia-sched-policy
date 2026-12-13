#define _GNU_SOURCE

#include <stdio.h>

#include "iox_bfq.skel.h"
#include "../common/iox_loader_common.h"
#include "../common/iox_cli_args.h"

int main(int argc, char **argv)
{
    struct iox_bfq_bpf *skel;
    struct iox_policy_args args;
    __u64 owner_token;
    int ret;

    iox_cli_set_usage("iox_bfq", NULL);
    if (iox_cli_parse_policy_args(argc, argv, &args, NULL, NULL))
        return 1;
    owner_token = iosched_loader_owner_token();

    skel = iox_bfq_bpf__open();
    if (!skel)
        return 1;

    if (iosched_loader_setup_policy_maps(skel->obj)) {
        iox_bfq_bpf__destroy(skel);
        return 1;
    }

    if (iosched_loader_setup_bfq_state_map(skel->obj)) {
        iox_bfq_bpf__destroy(skel);
        return 1;
    }

    bpf_map__set_map_flags(skel->maps.iox_bfq, BPF_F_LINK);
    if (iox_bfq_bpf__load(skel)) {
        iox_bfq_bpf__destroy(skel);
        return 1;
    }

    ret = iosched_loader_register_policy(args.cgroup,
                                         args.arb_prio,
                                         args.arb_weight,
                                         owner_token);
    if (ret) {
        iox_bfq_bpf__destroy(skel);
        return 1;
    }

    ret = iosched_loader_policy_attach_and_run(skel->obj,
                                               skel->maps.iox_bfq,
                                               "iox_bfq",
                                               args.cgroup,
                                               owner_token);
    iox_bfq_bpf__destroy(skel);
    return ret;
}
