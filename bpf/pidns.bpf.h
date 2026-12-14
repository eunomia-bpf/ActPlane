/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause */
/* Copyright (c) 2026 eunomia-bpf org. */
#ifndef __ACTPLANE_PIDNS_BPF_H
#define __ACTPLANE_PIDNS_BPF_H

/*
 * Process identities in the runtime's PID namespace.
 *
 * User space (seeded pids, protected pids, control-request callers) uses the
 * pids of the namespace the runtime runs in. bpf_get_current_pid_tgid() and
 * task->tgid are pids in the initial namespace. When the runtime is not in the
 * initial namespace (WSL2 distributions, most containers), the loader writes
 * that namespace's inode into ts_pidns, and every process identity the engine
 * reads goes through te_cur_tgid()/te_task_tgid()/te_task_pid(), which return
 * the pid at the namespace's level, or 0 for a task outside it. With ts_pidns
 * left zero (the initial namespace) they return the raw values as before.
 *
 * The legacy object has no tp_btf fork hook, so it never translates.
 */

#define TE_PIDNS_MAX_LEVEL 32

struct te_pidns_cfg {
	__u32 ino;		/* nsfs inode of the runtime's PID namespace; 0 = initial */
	__u32 level_plus_one;	/* level of that namespace + 1; 0 = not yet resolved */
};

#ifndef ACTPLANE_LEGACY_KERNEL
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct te_pidns_cfg);
} ts_pidns SEC(".maps");

static __always_inline struct te_pidns_cfg *te_pidns(void)
{
	__u32 zero = 0;
	struct te_pidns_cfg *cfg = bpf_map_lookup_elem(&ts_pidns, &zero);

	return cfg && cfg->ino ? cfg : NULL;
}

/* pid->numbers[i].nr if numbers[i] belongs to the runtime's namespace. The
 * first lookup that finds the namespace in a task's chain records its level. */
static __noinline pid_t te_pidns_nr(struct pid *pid)
{
	struct te_pidns_cfg *cfg = te_pidns();
	unsigned int level, top, i;
	struct upid up = {};
	void *numbers;

	if (!cfg || !pid)
		return 0;
	top = BPF_CORE_READ(pid, level);
	numbers = (void *)pid + bpf_core_field_offset(struct pid, numbers);
	if (cfg->level_plus_one) {
		level = cfg->level_plus_one - 1;
		if (level > top || level >= TE_PIDNS_MAX_LEVEL)
			return 0;
		if (bpf_probe_read_kernel(&up, sizeof(up),
					  numbers + level * sizeof(struct upid)))
			return 0;
		if (!up.ns || BPF_CORE_READ(up.ns, ns.inum) != cfg->ino)
			return 0;
		return up.nr;
	}
	for (i = 0; i < TE_PIDNS_MAX_LEVEL; i++) {
		if (i > top)
			break;
		if (bpf_probe_read_kernel(&up, sizeof(up),
					  numbers + i * sizeof(struct upid)))
			return 0;
		if (up.ns && BPF_CORE_READ(up.ns, ns.inum) == cfg->ino) {
			cfg->level_plus_one = i + 1;
			return up.nr;
		}
	}
	return 0;
}

static __always_inline pid_t te_task_pid(struct task_struct *task)
{
	if (!te_pidns())
		return BPF_CORE_READ(task, pid);
	return te_pidns_nr(BPF_CORE_READ(task, thread_pid));
}

static __always_inline pid_t te_task_tgid(struct task_struct *task)
{
	if (!te_pidns())
		return BPF_CORE_READ(task, tgid);
	return te_pidns_nr(BPF_CORE_READ(task, group_leader, thread_pid));
}

static __always_inline pid_t te_cur_tgid(void)
{
	if (!te_pidns())
		return bpf_get_current_pid_tgid() >> 32;
	return te_pidns_nr(BPF_CORE_READ((struct task_struct *)bpf_get_current_task(),
					 group_leader, thread_pid));
}
#else
#define te_pidns() ((struct te_pidns_cfg *)0)
#define te_task_pid(task) ((pid_t)BPF_CORE_READ((task), pid))
#define te_task_tgid(task) ((pid_t)BPF_CORE_READ((task), tgid))
#define te_cur_tgid() ((pid_t)(bpf_get_current_pid_tgid() >> 32))
#endif

#endif /* __ACTPLANE_PIDNS_BPF_H */
