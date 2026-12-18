// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define PROV_OP_EXECVE  1U
#define PROV_OP_CONNECT 2U
#define PROV_OP_OPENAT  3U

struct prov_policy {
    __u32 agent_pid;
    __u32 reserved;
};

struct syscall_prov_event {
    __u64 timestamp_ns;
    __u32 pid;
    __u32 ppid;
    __u32 uid;
    __u32 op_type;
    char comm[16];
    char target[64];
    __u32 extra_val;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct prov_policy);
} prov_policy_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 512 * 1024);
} prov_ringbuf SEC(".maps");

static __always_inline bool should_trace_current(struct task_struct *task, __u32 *out_pid, __u32 *out_ppid, __u32 *out_uid) {
    const __u64 pid_tgid = bpf_get_current_pid_tgid();
    const __u32 pid = (__u32)(pid_tgid >> 32);

    __u32 zero = 0;
    const struct prov_policy *pol = bpf_map_lookup_elem(&prov_policy_map, &zero);
    if (pol && pol->agent_pid != 0 && pid == pol->agent_pid) {
        return false;
    }

    *out_pid = pid;
    *out_uid = (__u32)bpf_get_current_uid_gid();
    *out_ppid = 0;
    if (task) {
        struct task_struct *parent = BPF_CORE_READ(task, real_parent);
        if (parent) {
            *out_ppid = (__u32)BPF_CORE_READ(parent, tgid);
        }
    }
    return true;
}

struct sys_enter_execve_args {
    unsigned short common_type;
    unsigned char common_flags;
    unsigned char common_preempt_count;
    int common_pid;
    int __syscall_nr;
    const char *filename;
    const char *const *argv;
    const char *const *envp;
};

SEC("tracepoint/syscalls/sys_enter_execve")
int tracepoint__syscalls__sys_enter_execve(struct sys_enter_execve_args *ctx) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    __u32 pid = 0, ppid = 0, uid = 0;
    if (!should_trace_current(task, &pid, &ppid, &uid)) {
        return 0;
    }

    struct syscall_prov_event *ev = bpf_ringbuf_reserve(&prov_ringbuf, sizeof(*ev), 0);
    if (!ev) return 0;

    ev->timestamp_ns = bpf_ktime_get_ns();
    ev->pid = pid;
    ev->ppid = ppid;
    ev->uid = uid;
    ev->op_type = PROV_OP_EXECVE;
    ev->extra_val = 0;
    bpf_get_current_comm(ev->comm, sizeof(ev->comm));
    __builtin_memset(ev->target, 0, sizeof(ev->target));

    if (ctx->filename) {
        bpf_probe_read_user_str(ev->target, sizeof(ev->target), ctx->filename);
    }
    bpf_ringbuf_submit(ev, 0);
    return 0;
}

struct sys_enter_connect_args {
    unsigned short common_type;
    unsigned char common_flags;
    unsigned char common_preempt_count;
    int common_pid;
    int __syscall_nr;
    int fd;
    struct sockaddr *uservaddr;
    int addrlen;
};

SEC("tracepoint/syscalls/sys_enter_connect")
int tracepoint__syscalls__sys_enter_connect(struct sys_enter_connect_args *ctx) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    __u32 pid = 0, ppid = 0, uid = 0;
    if (!should_trace_current(task, &pid, &ppid, &uid)) {
        return 0;
    }
    if (!ctx->uservaddr || ctx->addrlen < 16) {
        return 0;
    }

    struct sockaddr_in sin{};
    if (bpf_probe_read_user(&sin, sizeof(sin), ctx->uservaddr) != 0) {
        return 0;
    }
    if (sin.sin_family != 2) { // AF_INET = 2
        return 0;
    }

    struct syscall_prov_event *ev = bpf_ringbuf_reserve(&prov_ringbuf, sizeof(*ev), 0);
    if (!ev) return 0;

    ev->timestamp_ns = bpf_ktime_get_ns();
    ev->pid = pid;
    ev->ppid = ppid;
    ev->uid = uid;
    ev->op_type = PROV_OP_CONNECT;
    ev->extra_val = (__u32)bpf_ntohs(sin.sin_port);
    bpf_get_current_comm(ev->comm, sizeof(ev->comm));
    __builtin_memset(ev->target, 0, sizeof(ev->target));

    const __u32 s_ip = sin.sin_addr.s_addr;
    const unsigned char *b = (const unsigned char *)&s_ip;
    // Format dotted IPv4 string: "b[0].b[1].b[2].b[3]"
    char *p = ev->target;
    for (int oct = 0; oct < 4 && p < ev->target + 48; ++oct) {
        unsigned char val = b[oct];
        if (val >= 100) { *p++ = '0' + (val / 100); val %= 100; *p++ = '0' + (val / 10); val %= 10; *p++ = '0' + val; }
        else if (val >= 10) { *p++ = '0' + (val / 10); val %= 10; *p++ = '0' + val; }
        else { *p++ = '0' + val; }
        if (oct < 3) *p++ = '.';
    }
    *p = '\0';

    bpf_ringbuf_submit(ev, 0);
    return 0;
}

struct sys_enter_openat_args {
    unsigned short common_type;
    unsigned char common_flags;
    unsigned char common_preempt_count;
    int common_pid;
    int __syscall_nr;
    int dfd;
    const char *filename;
    int flags;
    umode_t mode;
};

SEC("tracepoint/syscalls/sys_enter_openat")
int tracepoint__syscalls__sys_enter_openat(struct sys_enter_openat_args *ctx) {
    // Only capture write/creation filesystem activity: O_WRONLY(1), O_RDWR(2), O_CREAT(64)
    if ((ctx->flags & 0x43) == 0) {
        return 0;
    }

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    __u32 pid = 0, ppid = 0, uid = 0;
    if (!should_trace_current(task, &pid, &ppid, &uid)) {
        return 0;
    }

    struct syscall_prov_event *ev = bpf_ringbuf_reserve(&prov_ringbuf, sizeof(*ev), 0);
    if (!ev) return 0;

    ev->timestamp_ns = bpf_ktime_get_ns();
    ev->pid = pid;
    ev->ppid = ppid;
    ev->uid = uid;
    ev->op_type = PROV_OP_OPENAT;
    ev->extra_val = (__u32)ctx->flags;
    bpf_get_current_comm(ev->comm, sizeof(ev->comm));
    __builtin_memset(ev->target, 0, sizeof(ev->target));

    if (ctx->filename) {
        bpf_probe_read_user_str(ev->target, sizeof(ev->target), ctx->filename);
    }
    bpf_ringbuf_submit(ev, 0);
    return 0;
}

char _license[] SEC("license") = "GPL";
