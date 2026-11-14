/* SPDX-License-Identifier: GPL-2.0 */
/*
 * scx_agent — a sched_ext scheduler that schedules by AGENT.
 *
 * On ACB-Linux every task carries its agent identity in the kernel
 * (task_struct->acb). scx_agent consumes it: all tasks share one
 * weighted-vtime DSQ, but APP agents and legacy tasks are charged
 * `app_charge` times more vtime per nanosecond than SYS agents.
 * The agent class — read directly from kernel memory under BPF CO-RE —
 * is the only differentiator, so a single sys-agent thread outruns any
 * number of app hogs by the charge ratio, while old binaries fair-share
 * among themselves exactly as before.
 */
#include <scx/common.bpf.h>

char _license[] SEC("license") = "GPL";

const volatile __u8 fifo_mode;
const volatile __u64 app_charge = 10;	/* vtime multiple charged to non-SYS */

#define SHARED_DSQ 0

/* ACB_CLASS_SYS from include/uapi/linux/acb.h */
#define ACB_CLASS_SYS 1

static u64 vtime_now;
UEI_DEFINE(uei);

/* [0] direct idle, [1] sys enqueues, [2] no-acb enqueues,
 * [3] attached but non-sys (classification debug) */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(key_size, sizeof(u32));
	__uint(value_size, sizeof(u64));
	__uint(max_entries, 4);
} stats SEC(".maps");

static void stat_inc(u32 idx)
{
	u64 *cnt_p = bpf_map_lookup_elem(&stats, &idx);
	if (cnt_p)
		(*cnt_p)++;
}

/* the line that makes this an agent-OS scheduler: the agent class is
 * read from the task's in-kernel ACB */
static bool task_is_sys(struct task_struct *p)
{
	/* the scheduler's own view of the agent: maintained by the ACB
	 * kernel subsystem, always readable from sched_ext programs */
	return p->scx.agent_class == ACB_CLASS_SYS;
}

s32 BPF_STRUCT_OPS(acb_select_cpu, struct task_struct *p, s32 prev_cpu,
		   u64 wake_flags)
{
	bool is_idle = false;
	s32 cpu;

	cpu = scx_bpf_select_cpu_dfl(p, prev_cpu, wake_flags, &is_idle);
	if (is_idle) {
		stat_inc(0);
		scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, SCX_SLICE_DFL, 0);
	}
	return cpu;
}

void BPF_STRUCT_OPS(acb_enqueue, struct task_struct *p, u64 enq_flags)
{

	if (fifo_mode) {
		scx_bpf_dsq_insert(p, SHARED_DSQ, SCX_SLICE_DFL, enq_flags);
	} else {
		u64 vtime = p->scx.dsq_vtime;

		if (time_before(vtime, vtime_now - SCX_SLICE_DFL))
			vtime = vtime_now - SCX_SLICE_DFL;

		scx_bpf_dsq_insert_vtime(p, SHARED_DSQ, SCX_SLICE_DFL, vtime,
					 enq_flags);
	}
}

void BPF_STRUCT_OPS(acb_dispatch, s32 cpu, struct task_struct *prev)
{
	scx_bpf_dsq_move_to_local(SHARED_DSQ);
}

void BPF_STRUCT_OPS(acb_running, struct task_struct *p)
{
	if (fifo_mode)
		return;
	if (time_before(vtime_now, p->scx.dsq_vtime))
		vtime_now = p->scx.dsq_vtime;
}

void BPF_STRUCT_OPS(acb_stopping, struct task_struct *p, bool runnable)
{
	u64 delta, mult;

	if (fifo_mode)
		return;

	/* the agent-aware part: SYS agents are charged 1x, everything
	 * else (APP agents and legacy tasks) app_charge x per ns */
	delta = SCX_SLICE_DFL - p->scx.slice;
	mult = task_is_sys(p) ? 1 : app_charge;
	p->scx.dsq_vtime += delta * mult * 100 / p->scx.weight;
}

void BPF_STRUCT_OPS(acb_enable, struct task_struct *p)
{
	p->scx.dsq_vtime = vtime_now;
}

s32 BPF_STRUCT_OPS_SLEEPABLE(acb_init)
{
	int ret;

	ret = scx_bpf_create_dsq(SHARED_DSQ, -1);
	if (ret) {
		scx_bpf_error("failed to create SHARED_DSQ (%d)", ret);
		return ret;
	}
	return 0;
}

void BPF_STRUCT_OPS(acb_exit, struct scx_exit_info *ei)
{
	UEI_RECORD(uei, ei);
}

SCX_OPS_DEFINE(acb_ops,
	       .select_cpu		= (void *)acb_select_cpu,
	       .enqueue			= (void *)acb_enqueue,
	       .dispatch		= (void *)acb_dispatch,
	       .running			= (void *)acb_running,
	       .stopping			= (void *)acb_stopping,
	       .enable			= (void *)acb_enable,
	       .init			= (void *)acb_init,
	       .exit			= (void *)acb_exit,
	       .name			= "acb");
