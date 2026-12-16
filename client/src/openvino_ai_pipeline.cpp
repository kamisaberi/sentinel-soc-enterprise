#include "agent/openvino_ai_pipeline.hpp"

#include <algorithm>
#include <cmath>
#include <filesystem>
#include <numeric>

namespace sentinel_agent {

OpenVinoAiPipeline::OpenVinoAiPipeline(const std::string& ir_registry_dir, const std::string& device)
    : anomaly_(device), shapley_xai_(device), counterfactual_cbf_(device) {
    namespace fs = std::filesystem;
    const fs::path base(ir_registry_dir);
    anomaly_.load_model((base / "anomaly_bvae_ov/model.xml").string(), "v1.0.0-baseline");
    shapley_xai_.load_model((base / "neural_shapley_xai_ov/model.xml").string(), "v1.0.0-baseline");
    counterfactual_cbf_.load_model((base / "counterfactual_cbf_ov/model.xml").string(), "v1.0.0-baseline");
}

std::string OpenVinoAiPipeline::feature_label(uint32_t idx) {
    static const char* kNames[32] = {
        "pkt_rate_pps", "byte_rate_bps", "syn_ratio", "rst_ratio",
        "dst_port_entropy", "src_ip_entropy", "payload_shannon_H", "iat_mean_us",
        "iat_jitter_us", "modbus_fc_code", "iec104_asdu_type", "ccsds_apid_drift",
        "gtpu_teid_churn", "plant_temp_c", "plant_pressure_psi", "plant_vibration_rpm",
        "cbf_margin_h", "valve_cmd_delta", "syscall_mprotect_rate", "rwx_page_flag",
        "execve_burst_rate", "socket_fanout", "honeynet_hit_flag", "csi_subcarrier_var",
        "csi_doppler_shift", "cobot_torque_nm", "cobot_jerk_ms3", "auth_fail_burst",
        "tls_pqc_downgrade", "dns_label_entropy", "sbom_hash_drift", "ring_backpressure"
    };
    return (idx < 32) ? kNames[idx] : ("feature_" + std::to_string(idx));
}

LocalAiDecision OpenVinoAiPipeline::analyze(const std::vector<float>& features_32,
                                            const std::vector<float>& plant_state_8,
                                            float xai_trigger_threshold) const {
    LocalAiDecision dec;
    const auto r_anom = anomaly_.infer(features_32);
    dec.model_version = r_anom.active_version;
    dec.total_openvino_us += r_anom.latency_us;

    // Numerically stable 2-class softmax
    const float m = std::max(r_anom.output[0], r_anom.output[1]);
    const float e0 = std::exp(r_anom.output[0] - m);
    const float e1 = std::exp(r_anom.output[1] - m);
    dec.anomaly_prob = e1 / (e0 + e1);

    // Binary entropy uncertainty [0..1]
    const float p = std::clamp(dec.anomaly_prob, 1e-6f, 1.0f - 1e-6f);
    dec.uncertainty = -(p * std::log2(p) + (1.0f - p) * std::log2(1.0f - p));

    // Rolling KL drift proxy against N(0, 0.35^2) baseline distribution
    double l2 = 0.0;
    for (float v : features_32) l2 += static_cast<double>(v) * static_cast<double>(v);
    dec.drift_kl_estimate = static_cast<float>(std::max(0.0, (l2 / 32.0) - 0.1225) * 0.25);

    if (dec.anomaly_prob >= xai_trigger_threshold) {
        const auto r_xai = shapley_xai_.infer(features_32);
        dec.total_openvino_us += r_xai.latency_us;

        float abs_sum = 1e-6f;
        for (float v : r_xai.output) abs_sum += std::abs(v);

        std::vector<uint32_t> order(r_xai.output.size());
        std::iota(order.begin(), order.end(), 0);
        std::partial_sort(order.begin(), order.begin() + 5, order.end(), [&](uint32_t a, uint32_t b) {
            return std::abs(r_xai.output[a]) > std::abs(r_xai.output[b]);
        });

        for (std::size_t k = 0; k < 5; ++k) {
            const uint32_t idx = order[k];
            dec.top_xai_drivers.push_back(XaiFeatureDriver{
                idx,
                feature_label(idx),
                (std::abs(r_xai.output[idx]) / abs_sum) * 100.0f,
                features_32[idx]
            });
        }

        if (plant_state_8.size() == 8) {
            const auto r_cf = counterfactual_cbf_.infer(plant_state_8);
            dec.counterfactual_generated = true;
            dec.safe_setpoints = r_cf.output;
            dec.counterfactual_us = r_cf.latency_us;
            dec.total_openvino_us += r_cf.latency_us;
        }
    }

    return dec;
}

void OpenVinoAiPipeline::hot_swap_slot(const std::string& slot,
                                       const std::string& xml_path,
                                       const std::string& version) {
    if (slot == "anomaly_bvae") {
        anomaly_.hot_swap_model(xml_path, version);
    } else if (slot == "neural_shapley_xai") {
        shapley_xai_.hot_swap_model(xml_path, version);
    } else if (slot == "counterfactual_cbf") {
        counterfactual_cbf_.hot_swap_model(xml_path, version);
    }
}

} // namespace sentinel_agent
