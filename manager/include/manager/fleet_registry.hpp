#pragma once

#include "fleet.pb.h"
#include "soc_common/crypto_mtls.hpp"
#include "soc_common/tpm_ima_attestation.hpp"

#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace sentinel_manager {

struct ManagedNode {
    std::string node_id;
    sentinel::nexus::HardwareIdentity identity;
    std::string cohort = "production"; // "canary" or "production"
    std::string active_model_version = "v1.0.0-baseline";
    std::string slab_head_sha256;
    uint64_t last_seen_ns = 0;
    bool online = true;
    sentinel::nexus::DeviceMetrics latest_metrics;
    std::vector<sentinel::nexus::SensorInfo> sensors;

    // Feature 1.3: Hardware-Rooted TPM 2.0 & IMA Attestation Posture
    bool attested = false;
    bool attestation_revoked = false;
    std::string attestation_mode = "UNATTESTED_LEGACY";
    std::string pcr0_sha256;
    std::string pcr2_sha256;
    std::string pcr10_sha256;
    uint64_t ima_entries = 0;
    uint64_t ima_violations = 0;
};

class FleetRegistry {
public:
    explicit FleetRegistry(uint32_t licensed_seats = 64);

    void set_strict_attestation(bool strict);
    bool register_node(const sentinel::nexus::RegistrationRequest& req, std::string& out_node_id, std::string& out_msg);
    bool record_heartbeat(const sentinel::nexus::HeartbeatRequest& req);
    bool deregister_node(const std::string& node_id);

    [[nodiscard]] bool is_node_ota_eligible(const std::string& node_id) const;
    [[nodiscard]] std::vector<ManagedNode> snapshot(uint64_t now_ns, uint64_t stale_after_ns = 15000000000ULL) const;
    [[nodiscard]] uint32_t licensed_seats() const { return licensed_seats_; }
    [[nodiscard]] uint32_t active_seats() const;
    [[nodiscard]] const soc_common::CryptoUtils::Ed25519KeyPairPem& signing_keypair() const { return signing_kp_; }

private:
    uint32_t licensed_seats_;
    bool strict_attestation_ = false;
    soc_common::CryptoUtils::Ed25519KeyPairPem signing_kp_;
    mutable std::mutex mu_;
    std::unordered_map<std::string, ManagedNode> nodes_;
    std::unordered_map<std::string, soc_common::PinnedAttestationBaseline> pinned_baselines_;
};

} // namespace sentinel_manager
