#include "agent/wx_edr_monitor.hpp"

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <csignal>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <sstream>

namespace sentinel_agent {

namespace {
constexpr std::size_t kMaxWatchedPrefixes = 16;
constexpr uint32_t kHookMmapFile = 1U;
constexpr uint32_t kHookFileMprotect = 2U;

struct WxLsmPolicy {
    uint32_t agent_pid;
    uint8_t enforce_global;
    uint8_t block_w_to_x;
    uint8_t reserved[2];
};
static_assert(sizeof(WxLsmPolicy) == 8);

struct WxPrefixEntry {
    uint32_t len;
    char prefix[16];
};
static_assert(sizeof(WxPrefixEntry) == 20);

struct WxLsmStats {
    uint64_t mmap_wx_blocked;
    uint64_t mprotect_wx_blocked;
};
static_assert(sizeof(WxLsmStats) == 16);

struct WxLsmKernelEvent {
    uint64_t timestamp_ns;
    uint64_t vma_start;
    uint64_t vma_end;
    uint32_t pid;
    uint32_t tid;
    uint32_t uid;
    uint32_t hook_type;
    uint64_t prot;
    char comm[16];
};
static_assert(sizeof(WxLsmKernelEvent) == 64);

std::string read_proc_comm(pid_t pid) {
    std::ifstream ifs("/proc/" + std::to_string(pid) + "/comm");
    std::string name;
    if (ifs) std::getline(ifs, name);
    return name;
}

std::string format_region(uint64_t start, uint64_t end) {
    if (start == 0 && end == 0) {
        return "pre_mmap_anonymous_rwx";
    }
    std::ostringstream oss;
    oss << std::hex << start << "-" << end;
    return oss.str();
}
} // namespace

WxEdrMonitor::~WxEdrMonitor() {
    detach_bpf_lsm();
}

int WxEdrMonitor::handle_ringbuf_event(void* ctx, void* data, std::size_t size) {
    if (!ctx || !data || size < sizeof(WxLsmKernelEvent)) {
        return 0;
    }
    auto* self = static_cast<WxEdrMonitor*>(ctx);
    const auto* kev = static_cast<const WxLsmKernelEvent*>(data);

    WxViolationEvent ev;
    ev.pid = static_cast<pid_t>(kev->pid);
    ev.process_name = std::string(kev->comm, ::strnlen(kev->comm, sizeof(kev->comm)));
    ev.rwx_region = format_region(kev->vma_start, kev->vma_end);
    ev.sigkill_dispatched = false;
    ev.pre_exec_blocked = true;
    ev.hook_name = (kev->hook_type == kHookMmapFile) ? "lsm/mmap_file" : "lsm/file_mprotect";
    ev.kernel_timestamp_ns = kev->timestamp_ns;
    ev.mitigation_latency_us = 0.0;

    self->pending_lsm_events_.push_back(std::move(ev));
    return 0;
}

bool WxEdrMonitor::attach_bpf_lsm(const std::string& bpf_obj_path,
                                  const std::vector<std::string>& watched_prefixes,
                                  bool global_enforce,
                                  bool block_w_to_x) {
    std::lock_guard<std::mutex> lock(lsm_mu_);
    if (lsm_obj_) {
        return lsm_active_.load(std::memory_order_acquire);
    }

    if (!std::filesystem::exists(bpf_obj_path)) {
        lsm_mode_ = "proc-fallback(bpf-obj-missing)";
        return false;
    }

    lsm_obj_ = bpf_object__open_file(bpf_obj_path.c_str(), nullptr);
    if (!lsm_obj_) {
        lsm_mode_ = "proc-fallback(open-failed)";
        return false;
    }

    if (bpf_object__load(lsm_obj_) != 0) {
        bpf_object__close(lsm_obj_);
        lsm_obj_ = nullptr;
        lsm_mode_ = "proc-fallback(need-CAP_BPF)";
        return false;
    }

    bpf_program* prog_mmap = bpf_object__find_program_by_name(lsm_obj_, "sentinel_lsm_mmap_file");
    bpf_program* prog_mprotect = bpf_object__find_program_by_name(lsm_obj_, "sentinel_lsm_file_mprotect");
    bpf_map* policy_map = bpf_object__find_map_by_name(lsm_obj_, "lsm_policy_map");
    bpf_map* prefix_map = bpf_object__find_map_by_name(lsm_obj_, "lsm_prefix_map");
    bpf_map* stats_map = bpf_object__find_map_by_name(lsm_obj_, "lsm_stats_map");
    bpf_map* rb_map = bpf_object__find_map_by_name(lsm_obj_, "wx_lsm_ringbuf");

    if (!prog_mmap || !prog_mprotect || !policy_map || !prefix_map || !stats_map || !rb_map) {
        bpf_object__close(lsm_obj_);
        lsm_obj_ = nullptr;
        lsm_mode_ = "proc-fallback(symbol-missing)";
        return false;
    }

    policy_map_fd_ = bpf_map__fd(policy_map);
    prefix_map_fd_ = bpf_map__fd(prefix_map);
    stats_map_fd_ = bpf_map__fd(stats_map);

    // Populate watched process comm prefixes before attaching hooks
    for (uint32_t i = 0; i < static_cast<uint32_t>(kMaxWatchedPrefixes); ++i) {
        WxPrefixEntry entry{};
        if (i < watched_prefixes.size()) {
            const std::string& p = watched_prefixes[i];
            const std::size_t plen = std::min<std::size_t>(p.size(), 15);
            entry.len = static_cast<uint32_t>(plen);
            std::memcpy(entry.prefix, p.data(), plen);
        }
        (void)bpf_map_update_elem(prefix_map_fd_, &i, &entry, BPF_ANY);
    }

    const uint32_t zero = 0;
    WxLsmPolicy policy{};
    policy.agent_pid = static_cast<uint32_t>(::getpid());
    policy.enforce_global = global_enforce ? 1U : 0U;
    policy.block_w_to_x = block_w_to_x ? 1U : 0U;
    if (bpf_map_update_elem(policy_map_fd_, &zero, &policy, BPF_ANY) != 0) {
        bpf_object__close(lsm_obj_);
        lsm_obj_ = nullptr;
        policy_map_fd_ = prefix_map_fd_ = stats_map_fd_ = -1;
        lsm_mode_ = "proc-fallback(policy-map-failed)";
        return false;
    }

    ringbuf_ = ring_buffer__new(bpf_map__fd(rb_map), &WxEdrMonitor::handle_ringbuf_event, this, nullptr);
    if (!ringbuf_) {
        bpf_object__close(lsm_obj_);
        lsm_obj_ = nullptr;
        policy_map_fd_ = prefix_map_fd_ = stats_map_fd_ = -1;
        lsm_mode_ = "proc-fallback(ringbuf-failed)";
        return false;
    }

    link_mmap_ = bpf_program__attach_lsm(prog_mmap);
    link_mprotect_ = bpf_program__attach_lsm(prog_mprotect);
    if (!link_mmap_ || !link_mprotect_) {
        if (link_mmap_) { bpf_link__destroy(link_mmap_); link_mmap_ = nullptr; }
        if (link_mprotect_) { bpf_link__destroy(link_mprotect_); link_mprotect_ = nullptr; }
        ring_buffer__free(ringbuf_);
        ringbuf_ = nullptr;
        bpf_object__close(lsm_obj_);
        lsm_obj_ = nullptr;
        policy_map_fd_ = prefix_map_fd_ = stats_map_fd_ = -1;
        lsm_mode_ = "proc-fallback(lsm-attach-denied)";
        return false;
    }

    lsm_mode_ = global_enforce ? "BPF_LSM_SYNC_EACCES(GLOBAL)" : "BPF_LSM_SYNC_EACCES(SCOPED)";
    lsm_active_.store(true, std::memory_order_release);
    return true;
}

void WxEdrMonitor::detach_bpf_lsm() {
    lsm_active_.store(false, std::memory_order_release);
    std::lock_guard<std::mutex> poll_lock(poll_mu_);
    std::lock_guard<std::mutex> lock(lsm_mu_);
    if (link_mmap_) {
        bpf_link__destroy(link_mmap_);
        link_mmap_ = nullptr;
    }
    if (link_mprotect_) {
        bpf_link__destroy(link_mprotect_);
        link_mprotect_ = nullptr;
    }
    if (ringbuf_) {
        ring_buffer__free(ringbuf_);
        ringbuf_ = nullptr;
    }
    if (lsm_obj_) {
        bpf_object__close(lsm_obj_);
        lsm_obj_ = nullptr;
    }
    policy_map_fd_ = prefix_map_fd_ = stats_map_fd_ = -1;
    lsm_mode_ = "proc-fallback";
    pending_lsm_events_.clear();
}

bool WxEdrMonitor::is_bpf_lsm_active() const noexcept {
    return lsm_active_.load(std::memory_order_acquire);
}

std::vector<WxViolationEvent> WxEdrMonitor::poll_lsm_events(int timeout_ms) {
    std::vector<WxViolationEvent> out;
    if (!lsm_active_.load(std::memory_order_acquire)) {
        return out;
    }
    std::lock_guard<std::mutex> poll_lock(poll_mu_);
    if (!ringbuf_) {
        return out;
    }
    pending_lsm_events_.clear();
    (void)ring_buffer__poll(ringbuf_, timeout_ms);
    out.swap(pending_lsm_events_);
    return out;
}

WxLsmStatsSnapshot WxEdrMonitor::read_lsm_stats() const {
    std::lock_guard<std::mutex> lock(lsm_mu_);
    WxLsmStatsSnapshot snap;
    snap.active = lsm_active_.load(std::memory_order_acquire);
    snap.mode = lsm_mode_;
    if (stats_map_fd_ < 0) {
        return snap;
    }

    const int ncpus = libbpf_num_possible_cpus();
    if (ncpus <= 0) {
        return snap;
    }
    std::vector<WxLsmStats> per_cpu(static_cast<std::size_t>(ncpus));
    uint32_t key = 0;
    if (bpf_map_lookup_elem(stats_map_fd_, &key, per_cpu.data()) == 0) {
        for (const auto& c : per_cpu) {
            snap.mmap_wx_blocked += c.mmap_wx_blocked;
            snap.mprotect_wx_blocked += c.mprotect_wx_blocked;
        }
    }
    return snap;
}

std::vector<WxViolationEvent> WxEdrMonitor::inspect_pid(pid_t pid, bool enforce_sigkill) const {
    std::vector<WxViolationEvent> hits;
    const auto t0 = std::chrono::steady_clock::now();

    std::ifstream maps("/proc/" + std::to_string(pid) + "/maps");
    if (!maps) return hits;

    const std::string comm = read_proc_comm(pid);
    std::string line;
    while (std::getline(maps, line)) {
        std::istringstream iss(line);
        std::string addr_range, perms;
        iss >> addr_range >> perms;
        if (perms == "rwxp") {
            WxViolationEvent ev;
            ev.pid = pid;
            ev.process_name = comm;
            ev.rwx_region = addr_range;
            ev.pre_exec_blocked = false;
            ev.hook_name = "proc_maps_scan";
            if (enforce_sigkill && pid > 1) {
                ev.sigkill_dispatched = (::kill(pid, SIGKILL) == 0);
            }
            const auto t1 = std::chrono::steady_clock::now();
            ev.mitigation_latency_us = std::chrono::duration<double, std::micro>(t1 - t0).count();
            hits.push_back(std::move(ev));
            break; // Process terminated synchronously on first W^X violation
        }
    }
    return hits;
}

std::vector<WxViolationEvent> WxEdrMonitor::scan_watched_processes(
    const std::vector<std::string>& name_prefixes,
    bool enforce_sigkill) const {
    std::vector<WxViolationEvent> all_hits;
    namespace fs = std::filesystem;
    std::error_code ec;
    for (const auto& entry : fs::directory_iterator("/proc", ec)) {
        if (!entry.is_directory()) continue;
        const std::string fname = entry.path().filename().string();
        if (fname.empty() || !std::isdigit(static_cast<unsigned char>(fname[0]))) continue;
        pid_t pid = 0;
        try {
            pid = static_cast<pid_t>(std::stoi(fname));
        } catch (...) {
            continue;
        }
        const std::string comm = read_proc_comm(pid);
        bool matched = false;
        for (const auto& pref : name_prefixes) {
            if (comm.rfind(pref, 0) == 0) {
                matched = true;
                break;
            }
        }
        if (matched) {
            auto sub = inspect_pid(pid, enforce_sigkill);
            all_hits.insert(all_hits.end(), sub.begin(), sub.end());
        }
    }
    return all_hits;
}

} // namespace sentinel_agent