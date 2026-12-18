#pragma once

#include <sys/types.h>
#include <atomic>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <vector>

struct bpf_object;
struct bpf_link;
struct ring_buffer;

namespace sentinel_agent {

struct CausalProvenanceNode {
    pid_t pid = 0;
    pid_t ppid = 0;
    std::string comm;
    std::string action;
    std::string detail;
    uint64_t timestamp_ns = 0;
};

struct CausalAncestryDag {
    pid_t trigger_pid = 0;
    std::string trigger_label;
    std::string root_cause_summary;
    std::vector<CausalProvenanceNode> nodes;
    std::string ancestry_path_str;
};

struct SyscallProvRecord {
    uint64_t timestamp_ns = 0;
    pid_t pid = 0;
    pid_t ppid = 0;
    uint32_t uid = 0;
    uint32_t op_type = 0; // 1 = execve, 2 = connect, 3 = openat
    std::string comm;
    std::string target;
    uint32_t extra_val = 0;
};

class SyscallProvenanceMgr {
public:
    SyscallProvenanceMgr() = default;
    ~SyscallProvenanceMgr();

    SyscallProvenanceMgr(const SyscallProvenanceMgr&) = delete;
    SyscallProvenanceMgr& operator=(const SyscallProvenanceMgr&) = delete;

    bool attach_ebpf_provenance(const std::string& bpf_obj_path);
    void detach_ebpf_provenance();

    void poll_ringbuf(int timeout_ms = 0);
    void record_event_userspace(SyscallProvRecord rec);

    // Reconstructs the complete causal DAG up to the initial ingress vector
    [[nodiscard]] CausalAncestryDag backtrack_causal_dag(
        pid_t trigger_pid,
        const std::string& trigger_label,
        const std::string& fallback_attacker_ip = "") const;

    [[nodiscard]] bool is_ebpf_active() const noexcept { return ebpf_active_.load(std::memory_order_acquire); }
    [[nodiscard]] std::size_t ring_size() const;

private:
    static int handle_ringbuf_event(void* ctx, void* data, std::size_t size);
    static pid_t probe_proc_ppid(pid_t pid);
    static std::string probe_proc_comm(pid_t pid);

    mutable std::mutex mu_;
    std::atomic<bool> ebpf_active_{false};
    bpf_object* bpf_obj_ = nullptr;
    bpf_link* link_execve_ = nullptr;
    bpf_link* link_connect_ = nullptr;
    bpf_link* link_openat_ = nullptr;
    ring_buffer* ringbuf_ = nullptr;
    int policy_map_fd_ = -1;

    std::deque<SyscallProvRecord> history_;
    static constexpr std::size_t kMaxHistory = 4096;
};

} // namespace sentinel_agent
