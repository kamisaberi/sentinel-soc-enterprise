#pragma once

#include "agent/ebpf_xdp_controller.hpp"
#include "soc_common/criteria_ast.hpp"
#include "soc_common/slab_envelope.hpp"

#include <string>
#include <vector>

namespace sentinel_agent {

struct SoarReceiptLocal {
    std::string rule_id;
    std::string action_type;
    std::string target;
    bool succeeded = false;
    double latency_us = 0.0;
    std::string slab_sha256;
};

class SyncSoarExecutor {
public:
    SyncSoarExecutor(std::string node_id, EbpfXdpController& xdp, soc_common::SlabVault& vault);

    [[nodiscard]] std::vector<SoarReceiptLocal> execute_matches(
        const std::vector<soc_common::RuleMatch>& matches,
        const std::string& attacker_ip,
        const std::string& target_sensor);

private:
    std::string node_id_;
    EbpfXdpController& xdp_;
    soc_common::SlabVault& vault_;
};

} // namespace sentinel_agent
