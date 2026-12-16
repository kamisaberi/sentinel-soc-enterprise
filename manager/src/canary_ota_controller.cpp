#include "manager/canary_ota_controller.hpp"

namespace sentinel_manager {

CanaryOtaController::CanaryOtaController(const soc_common::CryptoUtils::Ed25519KeyPairPem& signing_kp)
    : signing_kp_(signing_kp) {
    for (const auto& slot : {"anomaly_bvae", "neural_shapley_xai", "counterfactual_cbf", "trism_guardrail"}) {
        ModelReleaseState st;
        st.model_slot = slot;
        releases_[slot] = std::move(st);
    }
}

void CanaryOtaController::stage_canary_release(const std::string& model_slot,
                                               const std::string& version,
                                               const std::string& bundle_path,
                                               const std::string& sha256_hex) {
    std::lock_guard<std::mutex> lock(mu_);
    auto& st = releases_[model_slot];
    st.model_slot = model_slot;
    st.candidate_version = version;
    st.candidate_bundle_path = bundle_path;
    st.candidate_sha256 = sha256_hex;
    st.candidate_signature = soc_common::CryptoUtils::ed25519_sign(
        sha256_hex.data(), sha256_hex.size(), signing_kp_.private_key_pem);
    st.stage = sentinel::nexus::STAGE_CANARY_5_PCT;
    st.healthy_canary_reports = 0;
    st.rolled_back = false;
    st.last_event = "Staged " + version + " to Canary cohort (VM-2)";
}

sentinel::nexus::ModelPollResponse CanaryOtaController::poll_for_node(
    const std::string& cohort,
    const sentinel::nexus::ModelPollRequest& req) const {
    std::lock_guard<std::mutex> lock(mu_);
    sentinel::nexus::ModelPollResponse resp;
    const std::string slot = req.model_slot().empty() ? "anomaly_bvae" : req.model_slot();
    auto it = releases_.find(slot);
    if (it == releases_.end()) {
        resp.set_update_required(false);
        return resp;
    }
    const auto& st = it->second;
    resp.set_model_slot(slot);
    resp.set_stage(st.stage);

    std::string desired = st.active_fleet_version;
    if (st.stage == sentinel::nexus::STAGE_CANARY_5_PCT && cohort == "canary" && !st.candidate_version.empty()) {
        desired = st.candidate_version;
    }
    if (desired != req.active_model_version() && !desired.empty()) {
        resp.set_update_required(true);
        resp.set_target_version(desired);
        resp.set_model_sha256(st.candidate_sha256);
        resp.set_download_url(st.candidate_bundle_path);
        resp.set_precision("INT8");
        resp.set_ed25519_signature(st.candidate_signature.data(), st.candidate_signature.size());
    } else {
        resp.set_update_required(false);
        resp.set_target_version(desired);
    }
    return resp;
}

std::string CanaryOtaController::ingest_canary_health(const sentinel::nexus::CanaryHealthReport& rep) {
    std::lock_guard<std::mutex> lock(mu_);
    auto& st = releases_[rep.model_slot()];
    if (st.stage != sentinel::nexus::STAGE_CANARY_5_PCT || rep.model_version() != st.candidate_version) {
        return "IGNORED";
    }
    if (!rep.healthy() || rep.observed_fqr_pct() > st.max_allowed_fqr_pct || rep.observed_p99_us() > st.max_allowed_p99_us) {
        st.stage = sentinel::nexus::STAGE_FLEET_WIDE;
        st.candidate_version.clear();
        st.rolled_back = true;
        st.last_event = "AUTO-ROLLBACK triggered on Canary regression (FQR=" +
                        std::to_string(rep.observed_fqr_pct()) + "%, p99=" +
                        std::to_string(rep.observed_p99_us()) + " us)";
        return "ROLLED_BACK";
    }

    ++st.healthy_canary_reports;
    if (st.healthy_canary_reports >= st.required_canary_reports) {
        st.active_fleet_version = st.candidate_version;
        st.stage = sentinel::nexus::STAGE_FLEET_WIDE;
        st.last_event = "AUTO-PROMOTED " + st.active_fleet_version + " to FLEET_WIDE (VM-2 + VM-3)";
        return "PROMOTED_FLEET_WIDE";
    }
    st.last_event = "Canary healthy (" + std::to_string(st.healthy_canary_reports) + "/" +
                    std::to_string(st.required_canary_reports) + ")";
    return "CANARY_OBSERVING";
}

void CanaryOtaController::force_rollback(const std::string& model_slot, const std::string& reason) {
    std::lock_guard<std::mutex> lock(mu_);
    auto& st = releases_[model_slot];
    st.candidate_version.clear();
    st.stage = sentinel::nexus::STAGE_FLEET_WIDE;
    st.rolled_back = true;
    st.last_event = "Manual rollback: " + reason;
}

ModelReleaseState CanaryOtaController::state_for_slot(const std::string& model_slot) const {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = releases_.find(model_slot);
    if (it == releases_.end()) return ModelReleaseState{};
    return it->second;
}

} // namespace sentinel_manager
