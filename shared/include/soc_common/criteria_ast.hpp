#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

namespace soc_common {

using MetricMap = std::unordered_map<std::string, double>;

enum class CompareOp { GT, GE, LT, LE, EQ, NE };

struct CriteriaNode {
    enum class Kind { LEAF, ALL, ANY, NOT } kind = Kind::LEAF;
    std::string metric;
    CompareOp op = CompareOp::GE;
    double threshold = 0.0;
    std::vector<std::unique_ptr<CriteriaNode>> children;

    [[nodiscard]] bool evaluate(const MetricMap& metrics) const;
};

struct PolicyAction {
    std::string type; // "CBF_SAFE_CLAMP", "XDP_GLOBAL_BAN", "WX_SIGKILL", "SURGICAL_QUARANTINE", "DIVERT_TO_HONEYNET", "TRIGGER_XINFER_FORGE"
    std::unordered_map<std::string, std::string> params;
};

struct AutomationRule {
    std::string id;
    std::string name;
    bool enabled = true;
    int priority = 50;
    uint64_t cooldown_ms = 0;
    std::string mitre_technique;
    std::unique_ptr<CriteriaNode> root_condition;
    std::vector<PolicyAction> actions;
};

struct RuleMatch {
    std::string rule_id;
    std::string rule_name;
    int priority = 0;
    std::string mitre_technique;
    std::vector<PolicyAction> actions;
};

class CriteriaEngine {
public:
    void load_from_yaml_string(const std::string& yaml_text);
    void load_from_yaml_file(const std::string& file_path);

    // Evaluates all enabled rules in descending priority order with deterministic cooldown gating
    [[nodiscard]] std::vector<RuleMatch> evaluate(const MetricMap& metrics, uint64_t now_ms);

    [[nodiscard]] std::size_t rule_count() const { return rules_.size(); }

private:
    std::vector<AutomationRule> rules_;
    std::unordered_map<std::string, uint64_t> last_fired_ms_;
};

} // namespace soc_common
