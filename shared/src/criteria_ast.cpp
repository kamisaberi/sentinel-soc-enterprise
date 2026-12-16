#include "soc_common/criteria_ast.hpp"

#include <algorithm>
#include <cmath>
#include <stdexcept>

#include <yaml-cpp/yaml.h>

namespace soc_common {

namespace {
CompareOp parse_op(const std::string& op_str) {
    if (op_str == ">") return CompareOp::GT;
    if (op_str == ">=") return CompareOp::GE;
    if (op_str == "<") return CompareOp::LT;
    if (op_str == "<=") return CompareOp::LE;
    if (op_str == "==") return CompareOp::EQ;
    if (op_str == "!=") return CompareOp::NE;
    throw std::invalid_argument("Unknown comparison operator in criteria rule: " + op_str);
}

std::unique_ptr<CriteriaNode> parse_condition(const YAML::Node& node) {
    auto out = std::make_unique<CriteriaNode>();
    if (node["all"]) {
        out->kind = CriteriaNode::Kind::ALL;
        for (const auto& child : node["all"]) {
            out->children.push_back(parse_condition(child));
        }
        return out;
    }
    if (node["any"]) {
        out->kind = CriteriaNode::Kind::ANY;
        for (const auto& child : node["any"]) {
            out->children.push_back(parse_condition(child));
        }
        return out;
    }
    if (node["not"]) {
        out->kind = CriteriaNode::Kind::NOT;
        out->children.push_back(parse_condition(node["not"]));
        return out;
    }
    out->kind = CriteriaNode::Kind::LEAF;
    out->metric = node["metric"].as<std::string>();
    out->op = parse_op(node["op"].as<std::string>());
    out->threshold = node["value"].as<double>();
    return out;
}
} // namespace

bool CriteriaNode::evaluate(const MetricMap& metrics) const {
    switch (kind) {
        case Kind::ALL:
            for (const auto& c : children) {
                if (!c->evaluate(metrics)) return false;
            }
            return !children.empty();
        case Kind::ANY:
            for (const auto& c : children) {
                if (c->evaluate(metrics)) return true;
            }
            return false;
        case Kind::NOT:
            return !children.empty() && !children[0]->evaluate(metrics);
        case Kind::LEAF: {
            auto it = metrics.find(metric);
            if (it == metrics.end() || std::isnan(it->second)) return false;
            const double v = it->second;
            switch (op) {
                case CompareOp::GT: return v > threshold;
                case CompareOp::GE: return v >= threshold;
                case CompareOp::LT: return v < threshold;
                case CompareOp::LE: return v <= threshold;
                case CompareOp::EQ: return std::abs(v - threshold) < 1e-9;
                case CompareOp::NE: return std::abs(v - threshold) >= 1e-9;
            }
        }
    }
    return false;
}

void CriteriaEngine::load_from_yaml_string(const std::string& yaml_text) {
    YAML::Node root = YAML::Load(yaml_text);
    if (!root["rules"] || !root["rules"].IsSequence()) {
        throw std::invalid_argument("Criteria YAML missing top-level 'rules' sequence");
    }

    std::vector<AutomationRule> parsed;
    for (const auto& r : root["rules"]) {
        AutomationRule rule;
        rule.id = r["id"].as<std::string>();
        rule.name = r["name"].as<std::string>(rule.id);
        rule.enabled = r["enabled"].as<bool>(true);
        rule.priority = r["priority"].as<int>(50);
        rule.cooldown_ms = r["cooldown_ms"].as<uint64_t>(0);
        rule.mitre_technique = r["mitre_technique"].as<std::string>("");
        rule.root_condition = parse_condition(r["condition"]);

        if (r["actions"] && r["actions"].IsSequence()) {
            for (const auto& a : r["actions"]) {
                PolicyAction act;
                act.type = a["type"].as<std::string>();
                for (auto it = a.begin(); it != a.end(); ++it) {
                    const std::string k = it->first.as<std::string>();
                    if (k != "type") {
                        act.params[k] = it->second.as<std::string>();
                    }
                }
                rule.actions.push_back(std::move(act));
            }
        }
        parsed.push_back(std::move(rule));
    }

    std::sort(parsed.begin(), parsed.end(), [](const AutomationRule& a, const AutomationRule& b) {
        return a.priority > b.priority;
    });
    rules_ = std::move(parsed);
    last_fired_ms_.clear();
}

void CriteriaEngine::load_from_yaml_file(const std::string& file_path) {
    YAML::Node root = YAML::LoadFile(file_path);
    YAML::Emitter emitter;
    emitter << root;
    load_from_yaml_string(emitter.c_str());
}

std::vector<RuleMatch> CriteriaEngine::evaluate(const MetricMap& metrics, uint64_t now_ms) {
    std::vector<RuleMatch> matches;
    for (const auto& rule : rules_) {
        if (!rule.enabled || !rule.root_condition) continue;
        if (rule.cooldown_ms > 0) {
            auto it = last_fired_ms_.find(rule.id);
            if (it != last_fired_ms_.end() && (now_ms - it->second) < rule.cooldown_ms) {
                continue;
            }
        }
        if (rule.root_condition->evaluate(metrics)) {
            last_fired_ms_[rule.id] = now_ms;
            matches.push_back(RuleMatch{
                rule.id, rule.name, rule.priority, rule.mitre_technique, rule.actions
            });
        }
    }
    return matches;
}

} // namespace soc_common
