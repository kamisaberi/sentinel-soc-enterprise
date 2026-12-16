#pragma once

#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>

struct bpf_object;

namespace sentinel_agent {

struct XdpStatsSnapshot {
    uint64_t rx_packets = 0;
    uint64_t dropped_packets = 0;
    uint64_t ot_port_packets = 0;
    uint64_t gtpu_packets = 0;
    bool attached = false;
    std::string mode = "detached";
};

class EbpfXdpController {
public:
    EbpfXdpController() = default;
    ~EbpfXdpController();

    EbpfXdpController(const EbpfXdpController&) = delete;
    EbpfXdpController& operator=(const EbpfXdpController&) = delete;

    // Attaches compiled .bpf.o to NIC (DRV -> SKB fallback). Returns false cleanly if unprivileged.
    bool attach(const std::string& nic_name, const std::string& bpf_obj_path);
    void detach();

    bool block_ipv4(const std::string& ipv4_str);
    bool unblock_ipv4(const std::string& ipv4_str);
    [[nodiscard]] bool is_blocked_userspace(const std::string& ipv4_str) const;
    [[nodiscard]] XdpStatsSnapshot read_stats() const;

private:
    mutable std::mutex mu_;
    bpf_object* obj_ = nullptr;
    int prog_fd_ = -1;
    int blocked_map_fd_ = -1;
    int stats_map_fd_ = -1;
    unsigned int ifindex_ = 0;
    uint32_t attach_flags_ = 0;
    std::string mode_ = "detached";
    std::unordered_map<uint32_t, uint64_t> userspace_blocklist_;
};

} // namespace sentinel_agent
