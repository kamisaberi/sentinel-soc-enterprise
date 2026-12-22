#include <century/century.hpp>

#include <array>
#include <cstdint>
#include <iostream>

#define REQUIRE(cond)                                                              \
    do {                                                                           \
        if (!(cond)) {                                                             \
            std::cerr << "[FAIL] Line " << __LINE__ << ": " #cond << std::endl;   \
            return 1;                                                              \
        }                                                                          \
    } while (0)

int main() {
    using namespace sentinel::century;

    // Canonical registry completeness across all 5 tiers
    REQUIRE(kPillarRegistry.size() == 100U);
    REQUIRE(count_pillars_in_tier(0) == 20U);
    REQUIRE(count_pillars_in_tier(1) == 20U);
    REQUIRE(count_pillars_in_tier(2) == 15U);
    REQUIRE(count_pillars_in_tier(3) == 20U);
    REQUIRE(count_pillars_in_tier(4) == 25U);

    // Cross-tier smoke execution from installed /usr/local/include/century SDK
    REQUIRE(tier0::p05_ipc1000_compliant({true, 2U, 2U, 25.0, 32U}) == true);
    REQUIRE(tier1::p31_hvdc_lyapunov_safe(525.0, 0.2, 5.0, 0.1, 0.01) == true);
    REQUIRE(tier2::p25_etcs_headway_safe(500.0, 20.0) == true);

    const auto zk = tier2::p07_commit_sla_attestation(1.0, 25.0, "soc_enterprise_salt");
    REQUIRE(zk.sla_satisfied == true && zk.commitment_hex.size() == 64U);

    std::array<uint8_t, tier2::ShamirGf256::MAX_SHARES> sx{}, sy{};
    REQUIRE(tier2::ShamirGf256::split_byte(0xA5U, 3U, 5U, 42ULL, sx, sy) == true);
    uint8_t recovered = 0;
    const std::array<uint8_t, 3> rx = {sx[0], sx[2], sx[4]};
    const std::array<uint8_t, 3> ry = {sy[0], sy[2], sy[4]};
    REQUIRE(tier2::ShamirGf256::reconstruct_byte(rx, ry, recovered) == true && recovered == 0xA5U);

    const std::array<float, 4> w_safe = {2.0f, 0.0f, 0.0f, 1.0f};
    REQUIRE(tier3::p50_model_weight_safe(w_safe, 2, 2, 5.0) == true);
    REQUIRE(tier4::p41_synchrocheck_safe(2.0, 0.01, 1.0) == true);
    REQUIRE(tier4::p92_bsl4_pressure_safe(-35.0) == true);
    REQUIRE(frontier::f1_neuro_symbolic_cbf_pass(0.1, 0.5) == true);
    REQUIRE(frontier::f2_disentangle_fault_vs_attack(0.9, 0.8) == frontier::CausalDiagnosis::CYBER_ATTACK);

    std::cout << "[PASS] Enterprise consumer verified installed SentinelCenturyPillars SDK (100 Pillars + F1-F14).\n";
    return 0;
}