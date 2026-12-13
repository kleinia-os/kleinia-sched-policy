#ifndef IOX_BPF_DEBUG_H
#define IOX_BPF_DEBUG_H

#ifndef IOX_DEBUG
#define IOX_DEBUG 0
#endif

#if IOX_DEBUG
#define IOX_BPF_DBG(fmt, ...) bpf_printk("ioext: " fmt, ##__VA_ARGS__)
#define IOX_BPF_DBG_ONCE(flag, fmt, ...)                         \
    do {                                                          \
        if (!(flag)) {                                            \
            (flag) = 1;                                           \
            bpf_printk("ioext: " fmt, ##__VA_ARGS__);            \
        }                                                         \
    } while (0)
#else
#define IOX_BPF_DBG(fmt, ...) do { } while (0)
#define IOX_BPF_DBG_ONCE(flag, fmt, ...) do { } while (0)
#endif

/* Unconditional Sampled Printk for trace observation */
#define IOX_BPF_DBG_SAMPLED(period, fmt, ...)                \
    do {                                                          \
        static __u32 _sample_cnt = 0;                             \
        if ((__sync_fetch_and_add(&_sample_cnt, 1) % (period)) == 0) { \
            bpf_printk(fmt, ##__VA_ARGS__);                       \
        }                                                         \
    } while (0)

#endif
