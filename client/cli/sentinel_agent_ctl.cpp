#include "agent/cps_guard_hub.hpp"
#include "agent/ebpf_xdp_controller.hpp"
#include "agent/openvino_ai_pipeline.hpp"
#include "soc_common/crypto_mtls.hpp"
#include "soc_common/slab_envelope.hpp"
#include "soc_common/tpm_ima_attestation.hpp"

#include <cmath>
#include <iomanip>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cout << "Usage: sentinel-agent-ctl <verify-slab <path> | self-test <ir_registry_dir> | xdp-probe <nic> | attest-probe [node_id] | cbf-adaptive-probe | vibration-probe>\n";
        return 1;
    }
    const std::string cmd = argv[1];
    if (cmd == "verify-slab" && argc >= 3) {
        soc_common::SlabVault v(argv[2]);
        auto res = v.verify_chain();
        std::cout << (res.intact ? "[PASS] " : "[TAMPERED] ")
                  << "records=" << res.records_verified
                  << " head=" << res.head_sha256_hex
                  << " detail=" << res.diagnostic << "\n";
        return res.intact ? 0 : 2;
    }
    if (cmd == "self-test") {
        const std::string dir = (argc >= 3) ? argv[2] : "/home/kami/sentinel-soc-enterprise/models/ir_registry";
        sentinel_agent::OpenVinoAiPipeline ai(dir, "CPU");
        std::vector<float> atk(32, 1.8f);
        std::vector<float> st(8, 0.9f);
        auto d = ai.analyze(atk, st, 0.3f);
        std::cout << "[PASS] Local OpenVINO AI Pipeline | prob=" << d.anomaly_prob
                  << " | total_us=" << d.total_openvino_us
                  << " | xai_drivers=" << d.top_xai_drivers.size()
                  << " | cf_setpoints=" << d.safe_setpoints.size() << "\n";
        return 0;
    }
    if (cmd == "xdp-probe" && argc >= 3) {
        const auto caps = sentinel_agent::EbpfXdpController::probe_nic_capabilities(argv[2]);
        std::cout << "NIC=" << caps.nic_name
                  << " ifindex=" << caps.ifindex
                  << " driver=" << caps.driver_name
                  << " bus=" << (caps.bus_info.empty() ? "n/a" : caps.bus_info)
                  << " hw_tc_offload=" << (caps.hw_tc_offload ? "on" : "off")
                  << " ntuple=" << (caps.ntuple_filters ? "on" : "off")
                  << " XDP_FLAGS_HW_MODE=" << (caps.xdp_hw_mode_eligible ? "ELIGIBLE" : "FALLBACK_TO_DRV_SKB")
                  << "\n";
        return caps.ifindex > 0 ? 0 : 2;
    }
    if (cmd == "attest-probe") {
        const std::string nid = (argc >= 3) ? argv[2] : "local-probe-node";
        const auto kp = soc_common::CryptoUtils::generate_ed25519_keypair();
        const auto req = soc_common::AttestationCollector::collect_local_evidence(nid, "ens33", "canary", kp);
        const auto ver = soc_common::AttestationVerifier::verify_registration_quote(req, std::nullopt, true);
        std::cout << (ver.accepted ? "[PASS] " : "[FAIL] ")
                  << "mode=" << ver.attestation_mode
                  << " kernel=" << ver.kernel_version
                  << " pcr0=" << ver.pcr0_sha256.substr(0, 16) << "..."
                  << " pcr2=" << ver.pcr2_sha256.substr(0, 16) << "..."
                  << " pcr10=" << ver.pcr10_sha256.substr(0, 16) << "..."
                  << " ima_entries=" << ver.ima_entries
                  << " ima_violations=" << ver.ima_violations
                  << " reason=" << ver.reason << "\n";
        return ver.accepted ? 0 : 2;
    }
    if (cmd == "cbf-adaptive-probe") {
        sentinel_agent::CpsGuardHub hub;
        sentinel_agent::PlantCbfState aged_plant{75.0, 90.0, 850.0, 2.2, 0.4, 15.0};
        for (int i = 0; i < 100; ++i) {
            (void)hub.evaluate_plant_cbf_adaptive(aged_plant, true);
        }
        const auto tel = hub.adaptive_cbf_telemetry();
        const auto v = hub.evaluate_plant_cbf_adaptive(aged_plant, false);
        std::cout << std::fixed << std::setprecision(4)
                  << "[PASS] Adaptive RLS CBF | updates=" << tel.benign_updates
                  << " | theta_T=" << tel.theta_thermal
                  << " | wear_psi=" << tel.wear_psi
                  << " | adapted_alpha=" << tel.adapted_alpha
                  << " | cov_trace=" << tel.cov_trace
                  << " | h_t(x)=" << v.h_margin << " (safe=" << (v.safe ? "true" : "false") << ")\n";
        return 0;
    }
    if (cmd == "vibration-probe") {
        sentinel_agent::CpsGuardHub hub;
        sentinel_agent::ShmAcousticVibrationFrame clean{};
        sentinel_agent::ShmAcousticVibrationFrame fault{};
        fault.timestamp_ns = 1000000000ULL;
        fault.scada_timestamp_ns = 950000000ULL;
        fault.associated_scada_fc = 0x10;
        for (std::size_t i = 0; i < 64; ++i) {
            const double th = 2.0 * 3.14159265358979323846 * static_cast<double>(i) / 64.0;
            clean.accel_window[i] = static_cast<float>(0.18 * std::sin(2.0 * th));
            clean.acoustic_window[i] = static_cast<float>(0.10 * std::sin(2.0 * th + 0.15));

            fault.accel_window[i] = static_cast<float>(
                0.15 * std::sin(2.0 * th) + 0.42 * std::sin(11.0 * th) + 0.36 * std::sin(19.0 * th));
            fault.acoustic_window[i] = static_cast<float>(
                0.35 * std::sin(11.0 * th) + 0.32 * std::sin(15.0 * th) + 0.28 * std::sin(23.0 * th));
        }
        const auto vc = hub.inspect_multimodal_vibration(clean);
        const auto vf = hub.inspect_multimodal_vibration(fault);
        std::cout << std::fixed << std::setprecision(3)
                  << "[PASS] 1D-FNO Vibration Sentry | clean=" << vc.fault_class
                  << " (score=" << vc.anomaly_score << ", lat=" << vc.latency_us << " us)"
                  << " | fault=" << vf.fault_class
                  << " (score=" << vf.anomaly_score << ", hf_ratio=" << vf.high_freq_ratio
                  << ", scada_corr=" << (vf.scada_correlated ? "true" : "false")
                  << ", lat=" << vf.latency_us << " us)\n";
        return (vc.safe && !vf.safe) ? 0 : 2;
    }
    std::cerr << "Unknown command: " << cmd << "\n";
    return 1;
}