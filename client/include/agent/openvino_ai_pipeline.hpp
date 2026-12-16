#pragma once

#include "soc_common/openvino_session.hpp"

#include <string>
#include <vector>

namespace sentinel_agent {

struct XaiFeatureDriver {
    uint32_t index = 0;
    std::string feature_name;
    float shapley_pct = 0.0f;
    float observed_value = 0.0f;
};

struct LocalAiDecision {
    float anomaly_prob = 0.0f;
    float uncertainty = 0.0f;
    float drift_kl_estimate = 0.0f;
    double total_openvino_us = 0.0;
    std::string model_version;
    std::vector<XaiFeatureDriver> top_xai_drivers;
    bool counterfactual_generated = false;
    std::vector<float> safe_setpoints;
    double counterfactual_us = 0.0;
};

class OpenVinoAiPipeline {
public:
    explicit OpenVinoAiPipeline(const std::string& ir_registry_dir, const std::string& device = "CPU");

    [[nodiscard]] LocalAiDecision analyze(const std::vector<float>& features_32,
                                          const std::vector<float>& plant_state_8,
                                          float xai_trigger_threshold = 0.45f) const;

    // Atomic live hot-swap for Canary/Fleet OTA updates
    void hot_swap_slot(const std::string& slot, const std::string& xml_path, const std::string& version);

    [[nodiscard]] std::string anomaly_version() const { return anomaly_.active_version(); }

private:
    static std::string feature_label(uint32_t idx);

    soc_common::OpenVinoSession anomaly_;
    soc_common::OpenVinoSession shapley_xai_;
    soc_common::OpenVinoSession counterfactual_cbf_;
};

} // namespace sentinel_agent
