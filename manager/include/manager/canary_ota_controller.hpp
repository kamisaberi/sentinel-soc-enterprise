#pragma once

#include "model_ota.pb.h"
#include "soc_common/crypto_mtls.hpp"

#include <mutex>
#include <string>
#include <unordered_map>

namespace sentinel_manager {

struct ModelReleaseState {
    std::string model_slot;
    std::string active_fleet_version = "v1.0.0-baseline";
    std::string candidate_version;
    std::string candidate_bundle_path;
    std::string candidate_sha256;
    std::vector<uint8_t> candidate_signature;
    sentinel::nexus::RolloutStage stage = sentinel::nexus::STAGE_FLEET_WIDE;
    uint32_t healthy_canary_reports = 0;
    uint32_t required_canary_reports = 3;
    float max_allowed_fqr_pct = 1.5f;
    float max_allowed_p99_us = 250.0f;
    bool rolled_back = false;
    std::string last_event = "Baseline FP32 active";
};

class CanaryOtaController {
public:
    explicit CanaryOtaController(const soc_common::CryptoUtils::Ed25519KeyPairPem& signing_kp);

    void stage_canary_release(const std::string& model_slot,
                              const std::string& version,
                              const std::string& bundle_path,
                              const std::string& sha256_hex);

    [[nodiscard]] sentinel::nexus::ModelPollResponse poll_for_node(
        const std::string& cohort,
        const sentinel::nexus::ModelPollRequest& req) const;

    // Evaluates Canary telemetry: auto-promotes to FLEET_WIDE after N green reports, or auto-rolls back immediately on regression
    std::string ingest_canary_health(const sentinel::nexus::CanaryHealthReport& rep);

    void force_rollback(const std::string& model_slot, const std::string& reason);
    [[nodiscard]] ModelReleaseState state_for_slot(const std::string& model_slot) const;

private:
    soc_common::CryptoUtils::Ed25519KeyPairPem signing_kp_;
    mutable std::mutex mu_;
    std::unordered_map<std::string, ModelReleaseState> releases_;
};

} // namespace sentinel_manager
