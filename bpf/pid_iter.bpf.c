// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/*
 * Task iterator that maps pids between PID namespaces, for the Linux
 * 5.10-6.0 engine (which keys its maps by initial-namespace pids).
 *
 * A runtime inside a child namespace (WSL2, containers) only knows its own
 * namespace's pids. Walking the tasks as that runtime, the iterator records
 * the processes of the namespace `target_ns` whose namespace pid is listed in
 * `want`:
 *
 *   pids[<pid at the reader's namespace level>] = <initial-ns pid>
 *
 * Only the requested pids are stored, so the map stays tiny however many
 * processes the namespace has.
 *
 * Results go to a map, not to the iterator's seq_file. Some kernel builds
 * (for example Ubuntu mainline 6.0.19) carry hundreds of duplicate
 * `struct seq_file` entries in their BTF, and bpf_seq_printf() then rejects
 * the program. The map needs no seq_file at all.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define MAX_WANT 4

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* nsfs inode of the reader's PID namespace; set by userspace before load. */
const volatile __u32 target_ns = 0;
/* Namespace pids to translate; 0 marks an unused slot. */
const volatile __s32 want[MAX_WANT] = {};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8);
	__type(key, __u32);
	__type(value, __s32);
} pids SEC(".maps");

SEC("iter/task")
int dump_pids(struct bpf_iter__task *ctx)
{
	struct task_struct *task = ctx->task;
	struct task_struct *reader;
	struct upid up = {};
	struct pid *pid;
	unsigned int level;
	unsigned long off;
	__u32 local;
	__s32 kernel;
	int i;
	int hit = 0;

	/* One entry per process: skip non-leader threads. */
	if (!task || task->pid != task->tgid)
		return 0;

	reader = (struct task_struct *)bpf_get_current_task();
	level = BPF_CORE_READ(reader, thread_pid, level);
	pid = task->thread_pid;
	/* A process above the reader's level is not visible to it. */
	if (!pid || level > pid->level || level >= 32)
		return 0;

	off = bpf_core_field_offset(struct pid, numbers) +
	      level * bpf_core_type_size(struct upid);
	if (bpf_probe_read_kernel(&up, sizeof(up), (void *)pid + off))
		return 0;

	/* Drop processes of sibling namespaces that reuse the same number. */
	if (BPF_CORE_READ(up.ns, ns.inum) != target_ns)
		return 0;

#pragma unroll
	for (i = 0; i < MAX_WANT; i++) {
		if (want[i] && want[i] == up.nr)
			hit = 1;
	}
	if (!hit)
		return 0;

	local = up.nr;
	kernel = task->tgid;
	bpf_map_update_elem(&pids, &local, &kernel, BPF_ANY);
	return 0;
}
