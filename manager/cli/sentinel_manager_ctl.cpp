#include "manager/compliance_audit_engine.hpp"
#include "manager/pdf_dossier_generator.hpp"
#include "soc_common/crypto_mtls.hpp"
#include "soc_common/slab_envelope.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cout << "Usage: sentinel-manager-ctl <compliance-preview | verify-vault <slab_path> | export-pdf <out_path> [slab_path]>\n";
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
    if (cmd == "export-pdf" && argc >= 3) {
        const std::string out_path = argv[2];
        const std::string slab_path = (argc >= 4) ? argv[3] : "/tmp/sentinel_manager_global.slab";

        sentinel_manager::RegulatoryDossierInput in;
        in.site_id = "regional-hq-cli";
        in.federation_role = "parent";
        in.pqc_tunnel_mode = "PQC-MLKEM768+gRPC-mTLS";
        in.pqc_kem_ready = true;
        in.active_seats = 2;
        in.licensed_seats = 64;
        in.attested_nodes = 2;
        in.revoked_nodes = 0;
        in.active_fleet_model = "v1.0.0-baseline";
        in.trism_upar_pct = 0.0f;
        in.total_raw_alerts = 8;
        in.compression_ratio = 4.0;
        in.signing_kp = soc_common::CryptoUtils::generate_ed25519_keypair();

        if (std::filesystem::exists(slab_path)) {
            try {
                soc_common::SlabVault v(slab_path);
                auto audit = v.verify_chain();
                in.slab_intact = audit.intact;
                in.slab_records_verified = audit.records_verified;
                in.slab_head_sha256 = audit.head_sha256_hex;
                in.recent_slab_records = v.read_all(32);
            } catch (...) {
                in.slab_intact = false;
                in.slab_head_sha256 = "vault-open-error";
            }
        } else {
            in.slab_intact = true;
            in.slab_records_verified = 0;
            in.slab_head_sha256 = "empty-baseline-vault";
        }

        in.compliance_json = sentinel_manager::ComplianceAuditEngine::evaluate_six_frameworks(
            sentinel_manager::LiveComplianceInputs{
                in.slab_intact, in.slab_records_verified, in.active_seats,
                true, in.trism_upar_pct, true, true
            });

        const std::string pdf_data = sentinel_manager::PdfDossierGenerator::build_dossier_pdf(in);
        std::ofstream ofs(out_path, std::ios::binary | std::ios::trunc);
        if (!ofs) {
            std::cerr << "[FAIL] Unable to open output file for writing: " << out_path << "\n";
            return 1;
        }
        ofs.write(pdf_data.data(), static_cast<std::streamsize>(pdf_data.size()));
        std::cout << "[PASS] Exported Formal Regulatory PDF Dossier ("
                  << pdf_data.size() << " bytes) -> " << out_path << "\n";
        return 0;
    }

    std::cerr << "Unknown command: " << cmd << "\n";
    return 1;
}