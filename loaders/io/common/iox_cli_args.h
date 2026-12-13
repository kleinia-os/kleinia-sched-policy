#ifndef IOX_CLI_ARGS_H
#define IOX_CLI_ARGS_H

#include <getopt.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <linux/types.h>

#include <bpf/libbpf.h>

#include "iox_loader_common.h"

#define IOX_CLI_DEFAULT_CGROUP "/sys/fs/cgroup"

struct iox_policy_args {
    const char *cgroup;
    __u32 arb_prio;
    __u32 arb_weight;
};

typedef int (*iox_cli_extra_parse_fn)(__u32 opt, const char *arg);

static const char *iox_cli_usage_policy_name;
static const char *iox_cli_usage_extra_help;

static inline const char *iox_cli_prog_name(const char *prog)
{
    const char *slash;

    if (!prog)
        return "loader";

    slash = strrchr(prog, '/');
    return slash ? slash + 1 : prog;
}

static inline void iox_cli_set_usage(const char *policy_name,
                                       const char *extra_help)
{
    iox_cli_usage_policy_name = policy_name;
    iox_cli_usage_extra_help = extra_help;
}

static inline int iox_cli_verbose_print(enum libbpf_print_level level,
                                          const char *format,
                                          va_list args)
{
    (void)level;
    return vfprintf(stderr, format, args);
}

static inline void iox_cli_enable_verbose(void)
{
    libbpf_set_print(iox_cli_verbose_print);
}

static inline void iox_cli_policy_args_init(struct iox_policy_args *out)
{
    out->cgroup = IOX_CLI_DEFAULT_CGROUP;
    out->arb_prio = IOSCHED_DEFAULT_ARB_PRIO;
    out->arb_weight = IOSCHED_DEFAULT_ARB_WEIGHT;
}

static inline void iox_cli_print_usage(const char *prog,
                                         const char *policy_name,
                                         const struct option *extra,
                                         const char *extra_help)
{
    const struct option *opt;

    printf("Usage: %s [OPTIONS]\n", iox_cli_prog_name(prog));
    if (policy_name)
        printf("\nPolicy: %s\n", policy_name);

    printf("\nCommon options:\n");
    if (policy_name) {
        printf("  -c, --cgroup PATH        target cgroup path (default: %s)\n",
               IOX_CLI_DEFAULT_CGROUP);
        printf("  -p, --arb-prio U32       arbiter priority (default: %u)\n",
               IOSCHED_DEFAULT_ARB_PRIO);
        printf("  -W, --arb-weight U32     arbiter weight (default: %u)\n",
               IOSCHED_DEFAULT_ARB_WEIGHT);
    }
    printf("  -h, --help               print this help and exit\n");
    printf("  -v, --verbose            enable libbpf debug output\n");

    if (extra_help && *extra_help) {
        printf("\nPolicy-specific options:\n%s", extra_help);
        if (extra_help[strlen(extra_help) - 1] != '\n')
            printf("\n");
    } else if (extra) {
        printf("\nPolicy-specific options:\n");
        for (opt = extra; opt->name; opt++)
            printf("      --%s%s\n", opt->name,
                   opt->has_arg == no_argument ? "" : " VALUE");
    }
}

static inline int iox_cli_extra_count(const struct option *extra_opts)
{
    int count = 0;

    if (!extra_opts)
        return 0;

    while (extra_opts[count].name)
        count++;

    return count;
}

static inline struct option *iox_cli_build_policy_options(const struct option *extra_opts)
{
    static const struct option common_opts[] = {
        { "cgroup", required_argument, NULL, 'c' },
        { "arb-prio", required_argument, NULL, 'p' },
        { "arb-weight", required_argument, NULL, 'W' },
        { "help", no_argument, NULL, 'h' },
        { "verbose", no_argument, NULL, 'v' },
    };
    const size_t common_count = sizeof(common_opts) / sizeof(common_opts[0]);
    int extra_count = iox_cli_extra_count(extra_opts);
    struct option *opts;
    int i;

    opts = (struct option *)calloc(common_count + extra_count + 1, sizeof(*opts));
    if (!opts)
        return NULL;

    memcpy(opts, common_opts, sizeof(common_opts));
    for (i = 0; i < extra_count; i++)
        opts[common_count + i] = extra_opts[i];

    return opts;
}

static inline int iox_cli_parse_policy_args(int argc,
                                              char **argv,
                                              struct iox_policy_args *out,
                                              const struct option *extra_opts,
                                              iox_cli_extra_parse_fn extra_parse)
{
    struct option *long_opts;
    int opt;
    int ret = 0;

    if (!out)
        return -1;

    iox_cli_policy_args_init(out);
#if IOX_DEBUG
    iox_cli_enable_verbose();
#endif

    long_opts = iox_cli_build_policy_options(extra_opts);
    if (!long_opts) {
        fprintf(stderr, "failed to allocate CLI option table\n");
        return -1;
    }

    opterr = 0;
    optind = 1;
    while ((opt = getopt_long(argc, argv, ":c:p:W:hv", long_opts, NULL)) != -1) {
        switch (opt) {
        case 'c':
            out->cgroup = optarg;
            break;
        case 'p':
            out->arb_prio = iosched_loader_parse_u32(optarg,
                                                     IOSCHED_DEFAULT_ARB_PRIO);
            break;
        case 'W':
            out->arb_weight = iosched_loader_parse_u32(optarg,
                                                       IOSCHED_DEFAULT_ARB_WEIGHT);
            break;
        case 'h':
            iox_cli_print_usage(argv[0],
                                  iox_cli_usage_policy_name,
                                  extra_opts,
                                  iox_cli_usage_extra_help);
            free(long_opts);
            exit(0);
        case 'v':
            iox_cli_enable_verbose();
            break;
        case ':':
            fprintf(stderr, "option requires an argument\n");
            ret = -1;
            goto out;
        case '?':
            fprintf(stderr, "unknown option: %s\n", argv[optind - 1]);
            ret = -1;
            goto out;
        default:
            if (!extra_parse || extra_parse((__u32)opt, optarg)) {
                fprintf(stderr, "invalid option: %s\n", argv[optind - 1]);
                ret = -1;
                goto out;
            }
            break;
        }
    }

    if (optind < argc) {
        fprintf(stderr, "unexpected positional argument: %s\n", argv[optind]);
        ret = -1;
    }

out:
    if (ret)
        iox_cli_print_usage(argv[0],
                              iox_cli_usage_policy_name,
                              extra_opts,
                              iox_cli_usage_extra_help);
    free(long_opts);
    return ret;
}

static inline int iox_cli_parse_arbiter_args(int argc,
                                               char **argv,
                                               int *verbose_out)
{
    static const struct option long_opts[] = {
        { "help", no_argument, NULL, 'h' },
        { "verbose", no_argument, NULL, 'v' },
        { NULL, 0, NULL, 0 },
    };
    int opt;

    if (verbose_out)
        *verbose_out = 0;
#if IOX_DEBUG
    iox_cli_enable_verbose();
    if (verbose_out)
        *verbose_out = 1;
#endif

    opterr = 0;
    optind = 1;
    while ((opt = getopt_long(argc, argv, ":hv", long_opts, NULL)) != -1) {
        switch (opt) {
        case 'h':
            iox_cli_print_usage(argv[0], NULL, NULL, NULL);
            exit(0);
        case 'v':
            iox_cli_enable_verbose();
            if (verbose_out)
                *verbose_out = 1;
            break;
        case ':':
            fprintf(stderr, "option requires an argument\n");
            iox_cli_print_usage(argv[0], NULL, NULL, NULL);
            return -1;
        case '?':
        default:
            fprintf(stderr, "unknown option: %s\n", argv[optind - 1]);
            iox_cli_print_usage(argv[0], NULL, NULL, NULL);
            return -1;
        }
    }

    if (optind < argc) {
        fprintf(stderr, "unexpected positional argument: %s\n", argv[optind]);
        iox_cli_print_usage(argv[0], NULL, NULL, NULL);
        return -1;
    }

    return 0;
}

#endif
