#pragma once

#include "intelligence.pb.h"
#include "soc_common/crypto_mtls.hpp"
#include "soc_common/slab_envelope.hpp"

#include <nlohmann/json.hpp>
#include <cstdint>
#include <string>
#include <vector>

namespace sentinel_manager {

struct RegulatoryDossierInput {
    std::string site_id;
    std::string federation_role;
    std::string pqc_tunnel_mode;
    bool pqc_kem_ready = false;
    uint32_t active_seats = 0;
    uint32_t licensed_seats = 64;
    uint32_t attested_nodes = 0;
    uint32_t revoked_nodes = 0;
    bool slab_intact = true;
    uint64_t slab_records_verified = 0;
    std::string slab_head_sha256;
    std::string active_fleet_model;
    float trism_upar_pct = 0.0f;
    uint64_t total_raw_alerts = 0;
    double compression_ratio = 1.0;
    nlohmann::json compliance_json;
    std::vector<sentinel::nexus::KillChainIncident> incidents;
    std::vector<soc_common::SlabRecord> recent_slab_records;
    soc_common::CryptoUtils::Ed25519KeyPairPem signing_kp;
};

class PdfDossierGenerator {
public:
    // Generates a standards-compliant multi-page PDF-1.4 dossier signed with SHA-256 + Ed25519
    [[nodiscard]] static std::string build_dossier_pdf(const RegulatoryDossierInput& input);

private:
    static std::string pdf_escape(const std::string& raw, std::size_t max_len = 96);
};

} // namespace sentinel_manager