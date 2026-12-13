#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "../common/iox_bpf_debug.h"
#include "../common/iox_bpf_common.h"

char LICENSE[] SEC("license") = "GPL";

#define Q_WEDF_READ_DEADLINE_NS   50000000ULL
#define Q_WEDF_WRITE_DEADLINE_NS 500000000ULL
#define Q_WEDF_WINDOW_NS           5000000ULL
#define Q_WEDF_EXPIRE_GUARD_NS     1000000ULL
#define Q_WEDF_SECTOR_WRAP_SLACK 0xffffffffffffffffULL

struct iox_wedf_local_state {
    struct iosched_request_desc pending[IOSCHED_MAX_PENDING];
    __u32 pending_nr;
    __u64 last_sector;
    __u64 enqueued;
    __u64 dispatched;
    __u64 expired_dispatches;
    __u64 locality_dispatches;
};

struct iox_wedf_state_entry {
    struct bpf_spin_lock lock;
    struct iox_wedf_local_state state;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 64);
    __type(key, __u32);
    __type(value, struct iox_wedf_state_entry);
} state_map SEC(".maps");

IOX_POLICY_META_MAP(policy_meta);

static __always_inline struct iox_wedf_state_entry *state_lookup(__u64 hctx_idx)
{
    __u32 key = (__u32)hctx_idx;

    return bpf_map_lookup_elem(&state_map, &key);
}

static __always_inline __u64 wedf_base_deadline_ns(const struct iosched_request_desc *desc)
{
    return iosched_req_is_write(desc) ? Q_WEDF_WRITE_DEADLINE_NS :
        Q_WEDF_READ_DEADLINE_NS;
}

static __always_inline bool wedf_before(const struct iosched_request_desc *req,
                                        const struct iosched_request_desc *cur)
{
    __u64 req_late = req->deadline_ns + Q_WEDF_WINDOW_NS;
    __u64 cur_late = cur->deadline_ns + Q_WEDF_WINDOW_NS;

    if (req_late < cur->deadline_ns)
        return true;
    if (req->deadline_ns > cur_late)
        return false;
    return req->sector < cur->sector;
}

static __always_inline int wedf_insert(struct iox_wedf_local_state *state,
                                       const struct iosched_request_desc *req)
{
    __u32 pos = state->pending_nr;
    __u32 i;

    if (state->pending_nr >= IOSCHED_MAX_PENDING)
        return -1;

    for (i = 0; i < IOSCHED_MAX_PENDING; i++) {
        if (i >= state->pending_nr)
            break;
        if (wedf_before(req, &state->pending[i])) {
            pos = i;
            break;
        }
    }

    for (i = IOSCHED_MAX_PENDING - 1; i > 0; i--) {
        if (i <= pos || i > state->pending_nr)
            continue;
        state->pending[i] = state->pending[i - 1];
    }

    state->pending[pos] = *req;
    state->pending_nr++;
    state->enqueued++;
    return 0;
}

static __always_inline __u64 wedf_dispatch(struct iox_wedf_local_state *state,
                                           __u64 now_ns)
{
    struct iosched_request_desc picked;

    if (!state->pending_nr)
        return 0;

    picked = state->pending[0];
    if (!iosched_pop_head_32(state->pending, &state->pending_nr))
        return 0;

    state->last_sector = picked.sector + picked.cost;
    state->dispatched++;
    if (picked.deadline_ns <= now_ns + Q_WEDF_EXPIRE_GUARD_NS)
        state->expired_dispatches++;
    else
        state->locality_dispatches++;
    return picked.rq_ptr;
}

SEC("struct_ops/init_queue")
int BPF_PROG(init_queue, struct iosched_queue_ctx *qctx)
{
    return qctx && qctx->q ? 0 : -1;
}

SEC("struct_ops/exit_queue")
int BPF_PROG(exit_queue, struct iosched_queue_ctx *qctx)
{
    return qctx && qctx->q ? 0 : -1;
}

SEC("struct_ops/insert_request")
int BPF_PROG(insert_request, struct iosched_insert_ctx *ictx)
{
    struct iox_wedf_state_entry *entry;
    struct iosched_request_desc desc;
    int ret;

    if (!ictx || !ictx->rq)
        return -1;
    if ((__u64)ictx->rq < 0xffff000000000000ULL)
        return -1;

    iosched_policy_meta_begin_insert(&policy_meta, ictx->cgroup_id);
    if (iosched_policy_meta_is_draining(&policy_meta, ictx->cgroup_id)) {
        iosched_policy_meta_end_insert(&policy_meta, ictx->cgroup_id);
        return IOSCHED_INSERT_DEFER_TO_PARENT;
    }

    entry = state_lookup(ictx->hctx_idx);
    if (!entry) {
        iosched_policy_meta_end_insert(&policy_meta, ictx->cgroup_id);
        return -1;
    }

    desc = iosched_build_desc(ictx);
    desc.deadline_ns = desc.arrival_ns + wedf_base_deadline_ns(&desc);

    bpf_spin_lock(&entry->lock);
    ret = wedf_insert(&entry->state, &desc);
    bpf_spin_unlock(&entry->lock);

    if (ret) {
        iosched_policy_meta_end_insert(&policy_meta, ictx->cgroup_id);
        return -1;
    }

    iosched_policy_meta_note_insert(&policy_meta, ictx->cgroup_id);
    iosched_policy_meta_end_insert(&policy_meta, ictx->cgroup_id);
    IOX_BPF_DBG_SAMPLED(64,
                          "[iox_wedf] insert rq=%llx deadline=%llu sector=%llu hctx=%llu\n",
                          desc.rq_ptr, desc.deadline_ns, desc.sector,
                          desc.hctx_idx);
    return IOSCHED_INSERT_ACCEPT;
}

SEC("struct_ops/cgroup_dispatch")
__u64 BPF_PROG(cgroup_dispatch, struct iosched_arbiter_dispatch_ctx *dctx)
{
    struct iox_wedf_state_entry *entry;
    __u64 now_ns;
    __u64 rq_ptr;

    if (!dctx)
        return 0;

    entry = state_lookup(dctx->hctx_idx);
    if (!entry)
        return 0;

    now_ns = bpf_ktime_get_ns();
    bpf_spin_lock(&entry->lock);
    rq_ptr = wedf_dispatch(&entry->state, now_ns);
    bpf_spin_unlock(&entry->lock);

    if (rq_ptr)
        iosched_policy_meta_note_dispatch(&policy_meta, dctx->cgroup_id);
    return rq_ptr;
}

SEC("struct_ops/evacuate")
__u64 BPF_PROG(evacuate, struct iosched_arbiter_dispatch_ctx *dctx)
{
    struct iox_wedf_state_entry *entry;
    __u64 now_ns;
    __u64 rq_ptr;

    if (!dctx)
        return 0;

    entry = state_lookup(dctx->hctx_idx);
    if (!entry)
        return 0;

    now_ns = bpf_ktime_get_ns();
    bpf_spin_lock(&entry->lock);
    rq_ptr = wedf_dispatch(&entry->state, now_ns);
    bpf_spin_unlock(&entry->lock);

    if (rq_ptr)
        iosched_policy_meta_note_dispatch(&policy_meta, dctx->cgroup_id);
    return rq_ptr;
}

SEC(".struct_ops.link")
struct iosched_ext_ops iox_wedf = {
    .init_queue = (void *)init_queue,
    .exit_queue = (void *)exit_queue,
    .insert_request = (void *)insert_request,
    .cgroup_dispatch = (void *)cgroup_dispatch,
    .evacuate = (void *)evacuate,
    .name = "iox_wedf",
};
