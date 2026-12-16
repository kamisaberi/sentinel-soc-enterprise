#pragma once

#include "copilot_trism.pb.h"
#include "soc_common/openvino_session.hpp"

#include <atomic>
#include <string>
#include <vector>

namespace sentinel_manager {

class TrismCopilotService {
public:
    explicit TrismCopilotService(const std::string& trism_model_xml, const std::string& device = "CPU");

    [[nodiscard]] sentinel::nexus::TrismCheckResponse evaluate_action(
        const sentinel::nexus::TrismCheckRequest& req);

    // Produces grounded SOC response if TRiSM + CBF pass, or deterministic block notice
    [[nodiscard]] sentinel::nexus::CopilotTokenResponse answer_soc_prompt(
        const sentinel::nexus::CopilotPromptRequest& req,
        const std::string& live_soc_summary);

    [[nodiscard]] sentinel::nexus::TrismStatsResponse stats() const;

private:
    static std::vector<float> encode_prompt_features_32(const std::string& text, bool& out_rule_hit, std::string& out_reason);

    soc_common::OpenVinoSession trism_ov_;
    std::atomic<uint64_t> total_prompts_{0};
    std::atomic<uint64_t> blocked_injections_{0};
    std::atomic<uint64_t> blocked_physical_{0};
    std::atomic<uint64_t> total_latency_ns_{0};
};

} // namespace sentinel_manager
