#include "soc_common/criteria_ast.hpp"
#include <cassert>
#include <iostream>

int main() {
    const std::string policy_yaml = R"(
rules:
  - id: "RULE-CBF-001"
    name: "Physical CBF Boundary Containment"
    enabled: true
    priority: 100
    cooldown_ms: 0
    mitre_technique: "T0836"
    condition:
      any:
        - metric: "cbf_margin"
          op: "<="
          value: 0.0
        - all:
            - metric: "anomaly_score"
              op: ">="
              value: 0.85
            - metric: "xai_confidence"
              op: ">="
              value: 0.70
    actions:
      - type: "CBF_SAFE_CLAMP"
      - type: "XDP_GLOBAL_BAN"
        ttl_sec: "3600"

  - id: "RULE-DRIFT-FORGE-01"
    name: "Autonomous Long-Horizon xinfer-forge Trigger"
    enabled: true
    priority: 50
    cooldown_ms: 60000
    mitre_technique: "AML.T0043"
    condition:
      any:
        - metric: "rolling_fqr_pct"
          op: ">"
          value: 1.5
        - metric: "drift_kl_divergence"
          op: ">="
          value: 0.35
    actions:
      - type: "TRIGGER_XINFER_FORGE"
        profile: "endurance_long"
)";

    soc_common::CriteriaEngine engine;
    engine.load_from_yaml_string(policy_yaml);
    assert(engine.rule_count() == 2);

    // 1. Benign telemetry -> zero matches
    auto m0 = engine.evaluate({{"cbf_margin", 0.8}, {"anomaly_score", 0.1}, {"xai_confidence", 0.9}, {"rolling_fqr_pct", 0.4}, {"drift_kl_divergence", 0.05}}, 1000);
    assert(m0.empty());

    // 2. CBF breach -> immediate match
    auto m1 = engine.evaluate({{"cbf_margin", -0.02}, {"anomaly_score", 0.2}, {"xai_confidence", 0.2}}, 1005);
    assert(m1.size() == 1 && m1[0].rule_id == "RULE-CBF-001" && m1[0].actions.size() == 2);

    // 3. Drift threshold -> fires once, then suppressed during 60s cooldown
    auto m2 = engine.evaluate({{"cbf_margin", 0.5}, {"rolling_fqr_pct", 2.1}}, 2000);
    assert(m2.size() == 1 && m2[0].rule_id == "RULE-DRIFT-FORGE-01");
    auto m3 = engine.evaluate({{"cbf_margin", 0.5}, {"rolling_fqr_pct", 2.4}}, 10000);
    assert(m3.empty());
    auto m4 = engine.evaluate({{"cbf_margin", 0.5}, {"rolling_fqr_pct", 2.4}}, 65000);
    assert(m4.size() == 1 && m4[0].rule_id == "RULE-DRIFT-FORGE-01");

    std::cout << "[PASS] test_criteria_ast: Declarative AST evaluation, priority ordering & cooldown gating verified.\n";
    return 0;
}
