#include "manager/killchain_correlator.hpp"

#include <algorithm>

namespace sentinel_manager {

std::string KillChainCorrelator::stage_label_for_threat(sentinel::nexus::ThreatType t) {
    using TT = sentinel::nexus::ThreatType;
    switch (t) {
        case TT::THREAT_PORT_SWEEP:
        case TT::THREAT_HONEYNET_INTERACTION: return "1_RECON_AND_HONEYNET_LURE";
        case TT::THREAT_XDP_VOLUMETRIC_FLOOD:
        case TT::THREAT_BRUTE_FORCE: return "2_PERIMETER_FLOOD_ACCESS";
        case TT::THREAT_WX_MEMORY_VIOLATION:
        case TT::THREAT_EXPLOIT_PAYLOAD: return "3_KERNEL_MEMORY_EXPLOIT";
        case TT::THREAT_LATERAL_MOVEMENT:
        case TT::THREAT_C2_BEACON: return "4_CROSS_HOST_LATERAL_PIVOT";
        case TT::THREAT_SCADA_ANOMALY:
        case TT::THREAT_CBF_PHYSICS_BREACH: return "5_OT_CPS_PHYSICAL_IMPACT";
        case TT::THREAT_GENAI_PROMPT_INJECTION: return "6_GENAI_COPILOT_HIJACK";
        case TT::THREAT_CONCEPT_DRIFT_EVASION: return "7_CONCEPT_DRIFT_EVASION";
        default: return "0_ANOMALOUS_ACTIVITY";
    }
}

sentinel::nexus::KillChainIncident KillChainCorrelator::ingest_indicator(
    const sentinel::nexus::ThreatIndicator& ind) {
    std::lock_guard<std::mutex> lock(mu_);
    ++total_raw_alerts_;

    const std::string key = ind.attacker_ip().empty() ? ("unknown:" + ind.origin_node_id()) : ind.attacker_ip();
    auto it = by_attacker_.find(key);
    if (it == by_attacker_.end()) {
        ++incident_seq_;
        sentinel::nexus::KillChainIncident inc;
        inc.set_incident_id("INC-" + std::to_string(1000 + incident_seq_));
        inc.set_attacker_ip(key);
        inc.set_severity(ind.severity() != sentinel::nexus::SEVERITY_INFO ? ind.severity() : sentinel::nexus::SEVERITY_HIGH);
        inc.set_created_ns(ind.timestamp_ns());
        inc.set_updated_ns(ind.timestamp_ns());
        inc.set_case_status("CONTAINED");
        it = by_attacker_.emplace(key, std::move(inc)).first;
    }

    auto& inc = it->second;
    inc.set_updated_ns(std::max(inc.updated_ns(), ind.timestamp_ns()));
    inc.set_total_raw_alerts(inc.total_raw_alerts() + 1);
    inc.set_compression_ratio(static_cast<float>(inc.total_raw_alerts()));
    if (ind.severity() > inc.severity()) {
        inc.set_severity(ind.severity());
    }

    const std::string stage_name = stage_label_for_threat(ind.type());
    const std::string mitre = ind.mitre_technique_id().empty() ? "T1046" : ind.mitre_technique_id();
    bool merged_stage = false;
    for (int i = 0; i < inc.stages_size(); ++i) {
        auto* st = inc.mutable_stages(i);
        if (st->stage_name() == stage_name && st->target_node_id() == ind.origin_node_id()) {
            st->set_last_seen_ns(std::max(st->last_seen_ns(), ind.timestamp_ns()));
            st->set_raw_alerts_fused(st->raw_alerts_fused() + 1);
            merged_stage = true;
            break;
        }
    }
    if (!merged_stage) {
        auto* st = inc.add_stages();
        st->set_stage_name(stage_name);
        st->set_mitre_technique(mitre);
        st->set_target_node_id(ind.origin_node_id());
        st->set_first_seen_ns(ind.timestamp_ns());
        st->set_last_seen_ns(ind.timestamp_ns());
        st->set_raw_alerts_fused(1);
        st->set_mitigation_status(ind.soar_action_taken().empty() ? "ENFORCED" : ind.soar_action_taken());
        // Escalate to CRITICAL whenever attacker spans >= 2 stages or multiple hosts
        if (inc.stages_size() >= 2) {
            inc.set_severity(sentinel::nexus::SEVERITY_CRITICAL);
        }
    }

    if (ind.attributions_size() > 0) {
        inc.clear_top_xai_drivers();
        for (const auto& a : ind.attributions()) {
            *inc.add_top_xai_drivers() = a;
        }
    }
    if (ind.has_recovery()) {
        *inc.mutable_latest_recovery() = ind.recovery();
    }

    return inc;
}

bool KillChainCorrelator::update_case_status(const std::string& incident_id, const std::string& new_status) {
    std::lock_guard<std::mutex> lock(mu_);
    for (auto& [_, inc] : by_attacker_) {
        if (inc.incident_id() == incident_id) {
            inc.set_case_status(new_status);
            return true;
        }
    }
    return false;
}

std::vector<sentinel::nexus::KillChainIncident> KillChainCorrelator::list_incidents() const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<sentinel::nexus::KillChainIncident> out;
    out.reserve(by_attacker_.size());
    for (const auto& [_, inc] : by_attacker_) {
        out.push_back(inc);
    }
    std::sort(out.begin(), out.end(), [](const auto& a, const auto& b) {
        if (a.stages_size() != b.stages_size()) {
            return a.stages_size() > b.stages_size();
        }
        if (a.total_raw_alerts() != b.total_raw_alerts()) {
            return a.total_raw_alerts() > b.total_raw_alerts();
        }
        if (a.updated_ns() != b.updated_ns()) {
            return a.updated_ns() > b.updated_ns();
        }
        return a.incident_id() < b.incident_id();
    });
    return out;
}

CorrelatorStats KillChainCorrelator::stats() const {
    std::lock_guard<std::mutex> lock(mu_);
    CorrelatorStats s;
    s.total_raw_alerts = total_raw_alerts_;
    s.total_incidents = by_attacker_.size();
    s.compression_ratio = (s.total_incidents > 0)
        ? (static_cast<double>(s.total_raw_alerts) / static_cast<double>(s.total_incidents))
        : 1.0;
    return s;
}

} // namespace sentinel_manager
