#define _GNU_SOURCE

#include <stdio.h>

#include "iox_none.skel.h"
#include "../common/iox_loader_common.h"
#include "../common/iox_cli_args.h"

int main(int argc, char **argv)
{
    struct iox_none_bpf *skel;
    struct iox_policy_args args;
    __u64 owner_token;
    int ret;

    iox_cli_set_usage("iox_none", NULL);
    if (iox_cli_parse_policy_args(argc, argv, &args, NULL, NULL))
        return 1;
    owner_token = iosched_loader_owner_token();

    skel = iox_none_bpf__open();
    if (!skel)
        return 1;

    if (iosched_loader_setup_policy_maps(skel->obj)) {
        iox_none_bpf__destroy(skel);
        return 1;
    }

    bpf_map__set_map_flags(skel->maps.iox_none, BPF_F_LINK);
    if (iox_none_bpf__load(skel)) {
        iox_none_bpf__destroy(skel);
        return 1;
    }

    ret = iosched_loader_register_policy(args.cgroup,
                                         args.arb_prio,
                                         args.arb_weight,
                                         owner_token);
    if (ret) {
        iox_none_bpf__destroy(skel);
        return 1;
    }

    ret = iosched_loader_policy_attach_and_run(skel->obj,
                                               skel->maps.iox_none,
                                               "iox_none",
                                               args.cgroup,
                                               owner_token);
    iox_none_bpf__destroy(skel);
    return ret;
}
