#pragma once

#include "copilot_trism.pb.h"
#include "soc_common/openvino_session.hpp"

#include <sys/types.h>
#include <atomic>
#include <mutex>
#include <string>
#include <vector>

namespace sentinel_manager {

class TrismCopilotService {
public:
    explicit TrismCopilotService(const std::string& trism_model_xml, const std::string& device = "CPU");
    ~TrismCopilotService();

    TrismCopilotService(const TrismCopilotService&) = delete;
    TrismCopilotService& operator=(const TrismCopilotService&) = delete;

    // Configures and optionally launches the persistent OpenVINO-GenAI INT4 bridge if IR weights exist
    void configure_genai_bridge(const std::string& python_bin,
                                const std::string& bridge_script,
                                const std::string& slm_model_dir,
                                const std::string& unix_sock_path);
    void shutdown_genai_bridge();

    [[nodiscard]] bool genai_slm_active() const noexcept;
    [[nodiscard]] std::string genai_model_path() const;

    [[nodiscard]] sentinel::nexus::TrismCheckResponse evaluate_action(
        const sentinel::nexus::TrismCheckRequest& req);

    // Dual-gated (Pre-Gate + Post-Gate) grounded SOC Copilot synthesis (0.00% UPAR)
    [[nodiscard]] sentinel::nexus::CopilotTokenResponse answer_soc_prompt(
        const sentinel::nexus::CopilotPromptRequest& req,
        const std::string& live_soc_summary);

    [[nodiscard]] sentinel::nexus::TrismStatsResponse stats() const;

private:
    static std::vector<float> encode_prompt_features_32(const std::string& text, bool& out_rule_hit, std::string& out_reason);
    bool query_genai_unix_socket(const std::string& prompt,
                                 const std::string& context_json,
                                 std::string& out_reply,
                                 double& out_latency_ms) const;
    static std::string synthesize_grounded_fallback(const std::string& prompt,
                                                    const std::string& live_soc_summary);

    soc_common::OpenVinoSession trism_ov_;
    std::atomic<uint64_t> total_prompts_{0};
    std::atomic<uint64_t> blocked_injections_{0};
    std::atomic<uint64_t> blocked_physical_{0};
    std::atomic<uint64_t> total_latency_ns_{0};

    mutable std::mutex bridge_mu_;
    std::string python_bin_;
    std::string bridge_script_;
    std::string slm_model_dir_;
    std::string unix_sock_path_;
    pid_t bridge_pid_ = -1;
    std::atomic<bool> genai_active_{false};
};

} // namespace sentinel_manager