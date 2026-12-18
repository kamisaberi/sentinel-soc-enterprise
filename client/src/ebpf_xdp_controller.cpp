#include "agent/ebpf_xdp_controller.hpp"

#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <linux/ethtool.h>
#include <linux/if_link.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstring>
#include <vector>

namespace sentinel_agent {

namespace {
struct BpfXdpCounters {
    uint64_t rx_packets;
    uint64_t dropped_packets;
    uint64_t ot_port_packets;
    uint64_t gtpu_packets;
};

bool is_smartnic_hw_xdp_driver(const std::string& drv) {
    return drv == "nfp" || drv == "mlx5_core" || drv == "ice" ||
           drv == "bnxt_en" || drv == "netdevsim";
}
} // namespace

EbpfXdpController::~EbpfXdpController() {
    detach();
}

NicOffloadCapabilities EbpfXdpController::probe_nic_capabilities(const std::string& nic_name) {
    NicOffloadCapabilities caps;
    caps.nic_name = nic_name;
    caps.ifindex = if_nametoindex(nic_name.c_str());
    if (caps.ifindex == 0) {
        return caps;
    }
    if (nic_name == "lo") {
        caps.driver_name = "loopback";
        return caps;
    }

    const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        return caps;
    }

    ifreq ifr{};
    std::strncpy(ifr.ifr_name, nic_name.c_str(), IFNAMSIZ - 1);

    ethtool_drvinfo drv{};
    drv.cmd = ETHTOOL_GDRVINFO;
    ifr.ifr_data = reinterpret_cast<char*>(&drv);
    if (::ioctl(fd, SIOCETHTOOL, &ifr) == 0) {
        caps.driver_name = std::string(drv.driver, ::strnlen(drv.driver, sizeof(drv.driver)));
        caps.firmware_version = std::string(drv.fw_version, ::strnlen(drv.fw_version, sizeof(drv.fw_version)));
        caps.bus_info = std::string(drv.bus_info, ::strnlen(drv.bus_info, sizeof(drv.bus_info)));
    }

    std::vector<uint8_t> sset_buf(sizeof(ethtool_sset_info) + sizeof(uint32_t), 0);
    auto* sset = reinterpret_cast<ethtool_sset_info*>(sset_buf.data());
    sset->cmd = ETHTOOL_GSSET_INFO;
    sset->sset_mask = (1ULL << ETH_SS_FEATURES);
    ifr.ifr_data = reinterpret_cast<char*>(sset);
    if (::ioctl(fd, SIOCETHTOOL, &ifr) == 0 && sset->sset_mask != 0 && sset->data[0] > 0 && sset->data[0] <= 2048) {
        const uint32_t n_feat = sset->data[0];
        std::vector<uint8_t> str_buf(sizeof(ethtool_gstrings) + n_feat * ETH_GSTRING_LEN, 0);
        auto* gstr = reinterpret_cast<ethtool_gstrings*>(str_buf.data());
        gstr->cmd = ETHTOOL_GSTRINGS;
        gstr->string_set = ETH_SS_FEATURES;
        gstr->len = n_feat;
        ifr.ifr_data = reinterpret_cast<char*>(gstr);

        if (::ioctl(fd, SIOCETHTOOL, &ifr) == 0) {
            const uint32_t n_blocks = (n_feat + 31U) / 32U;
            std::vector<uint8_t> gf_buf(sizeof(ethtool_gfeatures) + n_blocks * sizeof(ethtool_get_features_block), 0);
            auto* gf = reinterpret_cast<ethtool_gfeatures*>(gf_buf.data());
            gf->cmd = ETHTOOL_GFEATURES;
            gf->size = n_blocks;
            ifr.ifr_data = reinterpret_cast<char*>(gf);

            if (::ioctl(fd, SIOCETHTOOL, &ifr) == 0) {
                for (uint32_t i = 0; i < n_feat; ++i) {
                    const char* raw_name = reinterpret_cast<const char*>(gstr->data + i * ETH_GSTRING_LEN);
                    const std::string fname(raw_name, ::strnlen(raw_name, ETH_GSTRING_LEN));
                    const uint32_t blk = i / 32U;
                    const uint32_t bit = (1U << (i % 32U));
                    const bool active = (gf->features[blk].active & bit) != 0;
                    const bool avail = (gf->features[blk].available & bit) != 0;

                    if (fname == "hw-tc-offload") {
                        caps.hw_tc_offload = active;
                        caps.hw_tc_offload_available = avail;
                    } else if (fname == "ntuple-filters") {
                        caps.ntuple_filters = active;
                    } else if (fname == "rx-hashing" || fname == "rxhash") {
                        caps.rxhash = active;
                    }
                }
            }
        }
    }

    ::close(fd);
    caps.xdp_hw_mode_eligible = caps.hw_tc_offload || is_smartnic_hw_xdp_driver(caps.driver_name);
    return caps;
}

bool EbpfXdpController::try_attach_host_modes(const std::string& bpf_obj_path) {
    obj_ = bpf_object__open_file(bpf_obj_path.c_str(), nullptr);
    if (!obj_ || libbpf_get_error(obj_)) {
        obj_ = nullptr;
        mode_ = "userspace-only(open-failed)";
        tier_ = XdpOffloadTier::OFFLOAD_USERSPACE;
        return false;
    }

    if (bpf_object__load(obj_) != 0) {
        bpf_object__close(obj_);
        obj_ = nullptr;
        mode_ = "userspace-only(need-CAP_BPF)";
        tier_ = XdpOffloadTier::OFFLOAD_USERSPACE;
        return false;
    }

    bpf_program* prog = bpf_object__find_program_by_name(obj_, "sentinel_xdp_guard_prog");
    bpf_map* block_map = bpf_object__find_map_by_name(obj_, "blocked_ipv4_map");
    bpf_map* stats_map = bpf_object__find_map_by_name(obj_, "xdp_stats_map");
    if (!prog || !block_map || !stats_map) {
        bpf_object__close(obj_);
        obj_ = nullptr;
        mode_ = "userspace-only(symbol-missing)";
        tier_ = XdpOffloadTier::OFFLOAD_USERSPACE;
        return false;
    }

    prog_fd_ = bpf_program__fd(prog);
    blocked_map_fd_ = bpf_map__fd(block_map);
    stats_map_fd_ = bpf_map__fd(stats_map);

    if (bpf_xdp_attach(static_cast<int>(ifindex_), prog_fd_, XDP_FLAGS_DRV_MODE, nullptr) == 0) {
        attach_flags_ = XDP_FLAGS_DRV_MODE;
        tier_ = XdpOffloadTier::OFFLOAD_DRV;
        mode_ = "XDP_DRV";
        return true;
    }
    if (bpf_xdp_attach(static_cast<int>(ifindex_), prog_fd_, XDP_FLAGS_SKB_MODE, nullptr) == 0) {
        attach_flags_ = XDP_FLAGS_SKB_MODE;
        tier_ = XdpOffloadTier::OFFLOAD_SKB;
        mode_ = "XDP_GENERIC";
        return true;
    }

    bpf_object__close(obj_);
    obj_ = nullptr;
    prog_fd_ = blocked_map_fd_ = stats_map_fd_ = -1;
    tier_ = XdpOffloadTier::OFFLOAD_USERSPACE;
    mode_ = "userspace-only(attach-denied)";
    return false;
}

bool EbpfXdpController::attach(const std::string& nic_name,
                               const std::string& bpf_obj_path,
                               bool prefer_hw_offload) {
    std::lock_guard<std::mutex> lock(mu_);
    if (obj_) return true;

    caps_ = probe_nic_capabilities(nic_name);
    ifindex_ = caps_.ifindex;
    if (ifindex_ == 0) {
        tier_ = XdpOffloadTier::OFFLOAD_USERSPACE;
        mode_ = "userspace-only(nic-not-found)";
        return false;
    }

    bool attached_ok = false;

    // Tier 1: Hardware SmartNIC / DPU ASIC TCAM Offload (XDP_FLAGS_HW_MODE)
    if (prefer_hw_offload && caps_.xdp_hw_mode_eligible) {
        bpf_object* hw_obj = bpf_object__open_file(bpf_obj_path.c_str(), nullptr);
        if (hw_obj && !libbpf_get_error(hw_obj)) {
            bpf_program* prog = bpf_object__find_program_by_name(hw_obj, "sentinel_xdp_guard_prog");
            bpf_map* block_map = bpf_object__find_map_by_name(hw_obj, "blocked_ipv4_map");
            bpf_map* stats_map = bpf_object__find_map_by_name(hw_obj, "xdp_stats_map");
            if (prog && block_map && stats_map) {
                bpf_program__set_ifindex(prog, ifindex_);
                (void)bpf_map__set_ifindex(block_map, ifindex_);
                if (bpf_object__load(hw_obj) == 0) {
                    const int pfd = bpf_program__fd(prog);
                    if (bpf_xdp_attach(static_cast<int>(ifindex_), pfd, XDP_FLAGS_HW_MODE, nullptr) == 0) {
                        obj_ = hw_obj;
                        prog_fd_ = pfd;
                        blocked_map_fd_ = bpf_map__fd(block_map);
                        stats_map_fd_ = bpf_map__fd(stats_map);
                        attach_flags_ = XDP_FLAGS_HW_MODE;
                        tier_ = XdpOffloadTier::OFFLOAD_HW_TCAM;
                        mode_ = "XDP_HW_TCAM";
                        attached_ok = true;
                    }
                }
            }
            if (!attached_ok) {
                bpf_object__close(hw_obj);
            }
        }
    }

    // Tier 2 & 3: Native Driver XDP (XDP_FLAGS_DRV_MODE) -> Generic SKB fallback
    if (!attached_ok) {
        attached_ok = try_attach_host_modes(bpf_obj_path);
    }

    if (!attached_ok) {
        return false;
    }

    // Flush any pre-populated userspace blocklist entries into kernel/TCAM map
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
    tier_ = XdpOffloadTier::OFFLOAD_USERSPACE;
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

NicOffloadCapabilities EbpfXdpController::capabilities() const {
    std::lock_guard<std::mutex> lock(mu_);
    return caps_;
}

XdpStatsSnapshot EbpfXdpController::read_stats() const {
    std::lock_guard<std::mutex> lock(mu_);
    XdpStatsSnapshot snap;
    snap.attached = (obj_ != nullptr);
    snap.mode = mode_;
    snap.driver_name = caps_.driver_name;
    snap.hw_tc_offload_capable = caps_.xdp_hw_mode_eligible;
    snap.hw_offload_active = (tier_ == XdpOffloadTier::OFFLOAD_HW_TCAM);
    snap.tcam_rules_offloaded = snap.hw_offload_active ? userspace_blocklist_.size() : 0;
    snap.tier = tier_;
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