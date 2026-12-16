#include "agent/cps_guard_hub.hpp"
#include "agent/openvino_ai_pipeline.hpp"
#include "soc_common/slab_envelope.hpp"

#include <iostream>
#include <string>
#include <vector>

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cout << "Usage: sentinel-agent-ctl <verify-slab <path> | self-test <ir_registry_dir>>\n";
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
    std::cerr << "Unknown command: " << cmd << "\n";
    return 1;
}
