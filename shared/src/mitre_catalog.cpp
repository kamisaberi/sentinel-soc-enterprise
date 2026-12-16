#include "soc_common/mitre_catalog.hpp"

#include <unordered_map>

namespace soc_common {

std::optional<MitreEntry> MitreCatalog::lookup(std::string_view technique_id) {
    static const std::unordered_map<std::string, MitreEntry> kCatalog = {
        {"T1498", {"T1498", "Impact", "Network Denial of Service (XDP Volumetric / GTP-U Flood)", "Enterprise"}},
        {"T1055", {"T1055", "Defense Evasion", "Process Injection / W^X Memory Violation", "Enterprise"}},
        {"T1046", {"T1046", "Discovery", "Network Service Discovery / Lateral Recon", "Enterprise"}},
        {"T1021", {"T1021", "Lateral Movement", "Remote Services Pivoting", "Enterprise"}},
        {"T0831", {"T0831", "Impact", "Manipulation of Control (RFC-Valid Physics Sabotage)", "ICS"}},
        {"T0855", {"T0855", "Impair Process Control", "Unauthorized Command Message (Modbus/IEC-104/CCSDS)", "ICS"}},
        {"T0836", {"T0836", "Impair Process Control", "Modify Parameter (CBF Safety Margin Breach)", "ICS"}},
        {"AML.T0051", {"AML.T0051", "Execution", "LLM Prompt Injection / GenAI Copilot Hijack", "Enterprise"}},
        {"AML.T0043", {"AML.T0043", "Defense Evasion", "Craft Adversarial Data / Concept Drift Evasion", "Enterprise"}}
    };
    auto it = kCatalog.find(std::string(technique_id));
    if (it == kCatalog.end()) return std::nullopt;
    return it->second;
}

} // namespace soc_common
