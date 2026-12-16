#pragma once

#include <nlohmann/json.hpp>
#include <string>

namespace sentinel_manager {

struct LiveComplianceInputs {
    bool slab_chain_intact = true;
    uint64_t slab_records = 0;
    uint32_t active_nodes = 0;
    bool cbf_enforced = true;
    float trism_upar_pct = 0.0f;
    bool canary_gate_enforced = true;
    bool zero_cloud_egress = true;
};

class ComplianceAuditEngine {
public:
    [[nodiscard]] static nlohmann::json evaluate_six_frameworks(const LiveComplianceInputs& in);
};

} // namespace sentinel_manager
