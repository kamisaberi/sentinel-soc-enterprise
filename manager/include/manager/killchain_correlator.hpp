#pragma once

#include "intelligence.pb.h"

#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace sentinel_manager {

struct CorrelatorStats {
    uint64_t total_raw_alerts = 0;
    uint64_t total_incidents = 0;
    double compression_ratio = 1.0;
};

class KillChainCorrelator {
public:
    // Ingests raw ThreatIndicator from any Client VM and fuses into cross-host KillChainIncident
    sentinel::nexus::KillChainIncident ingest_indicator(const sentinel::nexus::ThreatIndicator& ind);

    bool update_case_status(const std::string& incident_id, const std::string& new_status);
    [[nodiscard]] std::vector<sentinel::nexus::KillChainIncident> list_incidents() const;
    [[nodiscard]] CorrelatorStats stats() const;

private:
    static std::string stage_label_for_threat(sentinel::nexus::ThreatType t);

    mutable std::mutex mu_;
    uint64_t total_raw_alerts_ = 0;
    uint64_t incident_seq_ = 0;
    // Key: attacker_ip -> active correlated KillChainIncident
    std::unordered_map<std::string, sentinel::nexus::KillChainIncident> by_attacker_;
};

} // namespace sentinel_manager
