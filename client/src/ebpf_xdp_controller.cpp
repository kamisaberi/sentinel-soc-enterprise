#include "agent/ebpf_xdp_controller.hpp"

#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <linux/if_link.h>
#include <net/if.h>
#include <unistd.h>

#include <iostream>
#include <vector>

namespace sentinel_agent {

namespace {
struct BpfXdpCounters {
    uint64_t rx_packets;
    uint64_t dropped_packets;
    uint64_t ot_port_packets;
    uint64_t gtpu_packets;
};
} // namespace

EbpfXdpController::~EbpfXdpController() {
    detach();
}

bool EbpfXdpController::attach(const std::string& nic_name, const std::string& bpf_obj_path) {
    std::lock_guard<std::mutex> lock(mu_);
    if (obj_) return true;

    ifindex_ = if_nametoindex(nic_name.c_str());
    if (ifindex_ == 0) {
        mode_ = "userspace-only(nic-not-found)";
        return false;
    }

    obj_ = bpf_object__open_file(bpf_obj_path.c_str(), nullptr);
    if (!obj_ || libbpf_get_error(obj_)) {
        obj_ = nullptr;
        mode_ = "userspace-only(open-failed)";
        return false;
    }

    if (bpf_object__load(obj_) != 0) {
        bpf_object__close(obj_);
        obj_ = nullptr;
        mode_ = "userspace-only(need-CAP_BPF)";
        return false;
    }

    bpf_program* prog = bpf_object__find_program_by_name(obj_, "sentinel_xdp_guard_prog");
    bpf_map* block_map = bpf_object__find_map_by_name(obj_, "blocked_ipv4_map");
    bpf_map* stats_map = bpf_object__find_map_by_name(obj_, "xdp_stats_map");
    if (!prog || !block_map || !stats_map) {
        bpf_object__close(obj_);
        obj_ = nullptr;
        mode_ = "userspace-only(symbol-missing)";
        return false;
    }

    prog_fd_ = bpf_program__fd(prog);
    blocked_map_fd_ = bpf_map__fd(block_map);
    stats_map_fd_ = bpf_map__fd(stats_map);

    // Prefer native driver-mode XDP (vmxnet3), fallback to generic SKB mode
    if (bpf_xdp_attach(static_cast<int>(ifindex_), prog_fd_, XDP_FLAGS_DRV_MODE, nullptr) == 0) {
        attach_flags_ = XDP_FLAGS_DRV_MODE;
        mode_ = "XDP_DRV";
    } else if (bpf_xdp_attach(static_cast<int>(ifindex_), prog_fd_, XDP_FLAGS_SKB_MODE, nullptr) == 0) {
        attach_flags_ = XDP_FLAGS_SKB_MODE;
        mode_ = "XDP_GENERIC";
    } else {
        bpf_object__close(obj_);
        obj_ = nullptr;
        prog_fd_ = blocked_map_fd_ = stats_map_fd_ = -1;
        mode_ = "userspace-only(attach-denied)";
        return false;
    }

    // Flush any pre-populated userspace blocklist entries into kernel map
    for (const auto& [ip_nbo, cnt] : userspace_blocklist_) {
        uint64_t zero = cnt;
        bpf_map_update_elem(blocked_map_fd_, &ip_nbo, &zero, BPF_ANY);
    }
    return true;
}

void EbpfXdpController::detach() {
    std::lock_guard<std::mutex> lock(mu_);
    if (obj_ && ifindex_ > 0) {
        bpf_xdp_detach(static_cast<int>(ifindex_), attach_flags_, nullptr);
    }
    if (obj_) {
        bpf_object__close(obj_);
        obj_ = nullptr;
    }
    prog_fd_ = blocked_map_fd_ = stats_map_fd_ = -1;
    ifindex_ = 0;
    mode_ = "detached";
}

bool EbpfXdpController::block_ipv4(const std::string& ipv4_str) {
    in_addr addr{};
    if (inet_pton(AF_INET, ipv4_str.c_str(), &addr) != 1) {
        return false;
    }
    std::lock_guard<std::mutex> lock(mu_);
    const uint32_t key = addr.s_addr;
    uint64_t val = 0;
    userspace_blocklist_[key] = 0;
    if (blocked_map_fd_ >= 0) {
        return bpf_map_update_elem(blocked_map_fd_, &key, &val, BPF_ANY) == 0;
    }
    return true;
}

bool EbpfXdpController::unblock_ipv4(const std::string& ipv4_str) {
    in_addr addr{};
    if (inet_pton(AF_INET, ipv4_str.c_str(), &addr) != 1) {
        return false;
    }
    std::lock_guard<std::mutex> lock(mu_);
    const uint32_t key = addr.s_addr;
    userspace_blocklist_.erase(key);
    if (blocked_map_fd_ >= 0) {
        bpf_map_delete_elem(blocked_map_fd_, &key);
    }
    return true;
}

bool EbpfXdpController::is_blocked_userspace(const std::string& ipv4_str) const {
    in_addr addr{};
    if (inet_pton(AF_INET, ipv4_str.c_str(), &addr) != 1) return false;
    std::lock_guard<std::mutex> lock(mu_);
    return userspace_blocklist_.find(addr.s_addr) != userspace_blocklist_.end();
}

XdpStatsSnapshot EbpfXdpController::read_stats() const {
    std::lock_guard<std::mutex> lock(mu_);
    XdpStatsSnapshot snap;
    snap.attached = (obj_ != nullptr);
    snap.mode = mode_;
    if (stats_map_fd_ < 0) {
        return snap;
    }

    const int ncpus = libbpf_num_possible_cpus();
    if (ncpus <= 0) return snap;
    std::vector<BpfXdpCounters> per_cpu(static_cast<std::size_t>(ncpus));
    uint32_t key = 0;
    if (bpf_map_lookup_elem(stats_map_fd_, &key, per_cpu.data()) == 0) {
        for (const auto& c : per_cpu) {
            snap.rx_packets += c.rx_packets;
            snap.dropped_packets += c.dropped_packets;
            snap.ot_port_packets += c.ot_port_packets;
            snap.gtpu_packets += c.gtpu_packets;
        }
    }
    return snap;
}

} // namespace sentinel_agent
