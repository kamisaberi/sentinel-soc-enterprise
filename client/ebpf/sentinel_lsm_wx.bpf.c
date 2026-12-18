// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#ifndef EACCES
#define EACCES 13
#endif
#ifndef PROT_WRITE
#define PROT_WRITE 0x2UL
#endif
#ifndef PROT_EXEC
#define PROT_EXEC 0x4UL
#endif
#ifndef VM_WRITE
#define VM_WRITE 0x00000002UL
#endif

#define MAX_WATCHED_PREFIXES 16
#define HOOK_MMAP_FILE       1U
#define HOOK_FILE_MPROTECT   2U

struct wx_lsm_policy {
    __u32 agent_pid;
    __u8 enforce_global;
    __u8 block_w_to_x;
    __u8 reserved[2];
};

struct wx_prefix_entry {
    __u32 len;
    char prefix[16];
};

struct wx_lsm_stats {
    __u64 mmap_wx_blocked;
    __u64 mprotect_wx_blocked;
};

struct wx_lsm_event {
    __u64 timestamp_ns;
    __u64 vma_start;
    __u64 vma_end;
    __u32 pid;
    __u32 tid;
    __u32 uid;
    __u32 hook_type;
    __u64 prot;
    char comm[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct wx_lsm_policy);
} lsm_policy_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_WATCHED_PREFIXES);
    __type(key, __u32);
    __type(value, struct wx_prefix_entry);
} lsm_prefix_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct wx_lsm_stats);
} lsm_stats_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} wx_lsm_ringbuf SEC(".maps");

static __always_inline bool comm_matches_prefix(const char comm[16],
                                                const struct wx_prefix_entry *entry) {
    __u32 plen = entry->len;
    if (plen == 0 || plen > 15) {
        return false;
    }
    #pragma unroll
    for (__u32 j = 0; j < 15; ++j) {
        if (j < plen) {
            if (comm[j] != entry->prefix[j]) {
                return false;
            }
        }
    }
    return true;
}

static __always_inline bool should_enforce_current(const struct wx_lsm_policy *policy,
                                                   char out_comm[16]) {
    const __u64 pid_tgid = bpf_get_current_pid_tgid();
    const __u32 pid = (__u32)(pid_tgid >> 32);

    if (policy->agent_pid != 0 && pid == policy->agent_pid) {
        return false;
    }

    bpf_get_current_comm(out_comm, 16);

    if (policy->enforce_global != 0) {
        return true;
    }

    #pragma unroll
    for (__u32 i = 0; i < MAX_WATCHED_PREFIXES; ++i) {
        __u32 idx = i;
        const struct wx_prefix_entry *entry = bpf_map_lookup_elem(&lsm_prefix_map, &idx);
        if (entry && comm_matches_prefix(out_comm, entry)) {
            return true;
        }
    }
    return false;
}

static __always_inline void emit_wx_block_event(__u32 hook_type,
                                                __u64 prot,
                                                __u64 vma_start,
                                                __u64 vma_end,
                                                const char comm[16]) {
    __u32 zero = 0;
    struct wx_lsm_stats *stats = bpf_map_lookup_elem(&lsm_stats_map, &zero);
    if (stats) {
        if (hook_type == HOOK_MMAP_FILE) {
            stats->mmap_wx_blocked += 1;
        } else {
            stats->mprotect_wx_blocked += 1;
        }
    }

    struct wx_lsm_event *ev = bpf_ringbuf_reserve(&wx_lsm_ringbuf, sizeof(*ev), 0);
    if (!ev) {
        return;
    }

    const __u64 pid_tgid = bpf_get_current_pid_tgid();
    ev->timestamp_ns = bpf_ktime_get_ns();
    ev->vma_start = vma_start;
    ev->vma_end = vma_end;
    ev->pid = (__u32)(pid_tgid >> 32);
    ev->tid = (__u32)pid_tgid;
    ev->uid = (__u32)bpf_get_current_uid_gid();
    ev->hook_type = hook_type;
    ev->prot = prot;
    __builtin_memcpy(ev->comm, comm, sizeof(ev->comm));

    bpf_ringbuf_submit(ev, 0);
}

SEC("lsm/mmap_file")
int BPF_PROG(sentinel_lsm_mmap_file,
             struct file *file,
             unsigned long reqprot,
             unsigned long prot,
             unsigned long flags,
             int ret) {
    (void)file;
    (void)flags;

    if (ret != 0) {
        return ret;
    }

    const unsigned long eff_prot = reqprot | prot;
    if ((eff_prot & (PROT_WRITE | PROT_EXEC)) != (PROT_WRITE | PROT_EXEC)) {
        return 0;
    }

    __u32 zero = 0;
    const struct wx_lsm_policy *policy = bpf_map_lookup_elem(&lsm_policy_map, &zero);
    if (!policy) {
        return 0;
    }

    char comm[16] = {};
    if (!should_enforce_current(policy, comm)) {
        return 0;
    }

    emit_wx_block_event(HOOK_MMAP_FILE, (__u64)eff_prot, 0ULL, 0ULL, comm);
    return -EACCES;
}

SEC("lsm/file_mprotect")
int BPF_PROG(sentinel_lsm_file_mprotect,
             struct vm_area_struct *vma,
             unsigned long reqprot,
             unsigned long prot,
             int ret) {
    if (ret != 0) {
        return ret;
    }

    const unsigned long eff_prot = reqprot | prot;
    const bool wx_combo = (eff_prot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC);

    __u32 zero = 0;
    const struct wx_lsm_policy *policy = bpf_map_lookup_elem(&lsm_policy_map, &zero);
    if (!policy) {
        return 0;
    }

    bool w_to_x_transition = false;
    if (!wx_combo && policy->block_w_to_x != 0 && (eff_prot & PROT_EXEC) != 0 && vma != NULL) {
        const unsigned long vm_flags = (unsigned long)BPF_CORE_READ(vma, vm_flags);
        w_to_x_transition = (vm_flags & VM_WRITE) != 0;
    }

    if (!wx_combo && !w_to_x_transition) {
        return 0;
    }

    char comm[16] = {};
    if (!should_enforce_current(policy, comm)) {
        return 0;
    }

    __u64 start = 0;
    __u64 end = 0;
    if (vma != NULL) {
        start = (__u64)BPF_CORE_READ(vma, vm_start);
        end = (__u64)BPF_CORE_READ(vma, vm_end);
    }

    emit_wx_block_event(HOOK_FILE_MPROTECT, (__u64)eff_prot, start, end, comm);
    return -EACCES;
}

char _license[] SEC("license") = "GPL";