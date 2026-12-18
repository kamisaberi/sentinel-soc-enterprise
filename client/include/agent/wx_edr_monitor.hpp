#pragma once

#include <sys/types.h>
#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

struct bpf_object;
struct bpf_link;
struct ring_buffer;

namespace sentinel_agent {

struct WxViolationEvent {
    pid_t pid = 0;
    std::string process_name;
    std::string rwx_region;
    bool sigkill_dispatched = false;
    bool pre_exec_blocked = false;
    std::string hook_name = "proc_maps_scan";
    uint64_t kernel_timestamp_ns = 0;
    double mitigation_latency_us = 0.0;
};

struct WxLsmStatsSnapshot {
    uint64_t mmap_wx_blocked = 0;
    uint64_t mprotect_wx_blocked = 0;
    bool active = false;
    std::string mode = "proc-fallback";
};

class WxEdrMonitor {
public:
    WxEdrMonitor() = default;
    ~WxEdrMonitor();

    WxEdrMonitor(const WxEdrMonitor&) = delete;
    WxEdrMonitor& operator=(const WxEdrMonitor&) = delete;

    // Attaches synchronous CO-RE BPF-LSM hooks (lsm/mmap_file + lsm/file_mprotect).
    // Returns false cleanly when unprivileged or if BPF LSM is disabled in the kernel.
    bool attach_bpf_lsm(const std::string& bpf_obj_path,
                        const std::vector<std::string>& watched_prefixes,
                        bool global_enforce = false,
                        bool block_w_to_x = false);
    void detach_bpf_lsm();

    [[nodiscard]] bool is_bpf_lsm_active() const noexcept;
    [[nodiscard]] std::vector<WxViolationEvent> poll_lsm_events(int timeout_ms = 0);
    [[nodiscard]] WxLsmStatsSnapshot read_lsm_stats() const;

    // Fallback: inspects /proc/<pid>/maps for unauthorized anonymous rwxp memory and synchronously SIGKILLs
    [[nodiscard]] std::vector<WxViolationEvent> inspect_pid(pid_t pid, bool enforce_sigkill = true) const;

    // Fallback: scans all watched process names (e.g., "sentinel-vm2-it", "wx_payload") across /proc
    [[nodiscard]] std::vector<WxViolationEvent> scan_watched_processes(
        const std::vector<std::string>& name_prefixes,
        bool enforce_sigkill = true) const;

private:
    static int handle_ringbuf_event(void* ctx, void* data, std::size_t size);

    mutable std::mutex lsm_mu_;
    std::mutex poll_mu_;
    std::atomic<bool> lsm_active_{false};

    bpf_object* lsm_obj_ = nullptr;
    bpf_link* link_mmap_ = nullptr;
    bpf_link* link_mprotect_ = nullptr;
    ring_buffer* ringbuf_ = nullptr;
    int policy_map_fd_ = -1;
    int prefix_map_fd_ = -1;
    int stats_map_fd_ = -1;
    std::string lsm_mode_ = "proc-fallback";

    std::vector<WxViolationEvent> pending_lsm_events_;
};

} // namespace sentinel_agent