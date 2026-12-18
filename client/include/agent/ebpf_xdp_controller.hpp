#pragma once

#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>

struct bpf_object;

namespace sentinel_agent {

enum class XdpOffloadTier {
    OFFLOAD_HW_TCAM = 0,
    OFFLOAD_DRV = 1,
    OFFLOAD_SKB = 2,
    OFFLOAD_USERSPACE = 3
};

struct NicOffloadCapabilities {
    std::string nic_name;
    std::string driver_name = "unknown";
    std::string firmware_version;
    std::string bus_info;
    unsigned int ifindex = 0;
    bool hw_tc_offload = false;
    bool hw_tc_offload_available = false;
    bool ntuple_filters = false;
    bool rxhash = false;
    bool xdp_hw_mode_eligible = false;
};

struct XdpStatsSnapshot {
    uint64_t rx_packets = 0;
    uint64_t dropped_packets = 0;
    uint64_t ot_port_packets = 0;
    uint64_t gtpu_packets = 0;
    bool attached = false;
    std::string mode = "detached";
    std::string driver_name = "unknown";
    bool hw_tc_offload_capable = false;
    bool hw_offload_active = false;
    uint64_t tcam_rules_offloaded = 0;
    XdpOffloadTier tier = XdpOffloadTier::OFFLOAD_USERSPACE;
};

class EbpfXdpController {
public:
    EbpfXdpController() = default;
    ~EbpfXdpController();

    EbpfXdpController(const EbpfXdpController&) = delete;
    EbpfXdpController& operator=(const EbpfXdpController&) = delete;

    // Zero-fork Linux ethtool ioctl probe for SmartNIC TCAM/XDP offload capabilities
    [[nodiscard]] static NicOffloadCapabilities probe_nic_capabilities(const std::string& nic_name);

    // Attaches compiled .bpf.o to NIC (HW_TCAM -> DRV -> SKB fallback). Returns false cleanly if unprivileged.
    bool attach(const std::string& nic_name, const std::string& bpf_obj_path, bool prefer_hw_offload = true);
    void detach();

    bool block_ipv4(const std::string& ipv4_str);
    bool unblock_ipv4(const std::string& ipv4_str);
    [[nodiscard]] bool is_blocked_userspace(const std::string& ipv4_str) const;
    [[nodiscard]] XdpStatsSnapshot read_stats() const;
    [[nodiscard]] NicOffloadCapabilities capabilities() const;

private:
    bool try_attach_host_modes(const std::string& bpf_obj_path);

    mutable std::mutex mu_;
    bpf_object* obj_ = nullptr;
    int prog_fd_ = -1;
    int blocked_map_fd_ = -1;
    int stats_map_fd_ = -1;
    unsigned int ifindex_ = 0;
    uint32_t attach_flags_ = 0;
    XdpOffloadTier tier_ = XdpOffloadTier::OFFLOAD_USERSPACE;
    NicOffloadCapabilities caps_;
    std::string mode_ = "detached";
    std::unordered_map<uint32_t, uint64_t> userspace_blocklist_;
};

} // namespace sentinel_agent