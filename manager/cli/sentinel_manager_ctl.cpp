#include "manager/compliance_audit_engine.hpp"
#include "soc_common/slab_envelope.hpp"

#include <iostream>
#include <string>

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cout << "Usage: sentinel-manager-ctl <compliance-preview | verify-vault <slab_path>>\n";
        return 1;
    }
    const std::string cmd = argv[1];
    if (cmd == "compliance-preview") {
        auto report = sentinel_manager::ComplianceAuditEngine::evaluate_six_frameworks(
            sentinel_manager::LiveComplianceInputs{true, 100, 2, true, 0.0f, true, true});
        std::cout << report.dump(2) << "\n";
        return 0;
    }
    if (cmd == "verify-vault" && argc >= 3) {
        soc_common::SlabVault v(argv[2]);
        auto res = v.verify_chain();
        std::cout << (res.intact ? "[PASS] " : "[TAMPERED] ")
                  << "records=" << res.records_verified << " head=" << res.head_sha256_hex << "\n";
        return res.intact ? 0 : 2;
    }
    return 1;
}
