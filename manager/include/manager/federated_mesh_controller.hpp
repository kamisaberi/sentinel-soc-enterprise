#pragma once

#include "intelligence.pb.h"
#include "net_guard/crypto/pqc_kem_engine.hpp"
#include "soc_common/crypto_mtls.hpp"

#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace sentinel_manager {

struct FederationStatusSnapshot {
    std::string site_id;
    std::string role;
    std::string parent_addr;
    std::string wg_iface;
    std::string tunnel_transport_mode;
    bool pqc_kem_ready = false;
    std::string pqc_kem_algorithm;
    std::size_t peer_count = 0;
    std::size_t total_vaccines = 0;
    std::size_t federated_bans_count = 0;
    uint64_t sync_rounds = 0;
};

class FederatedMeshController {
public:
    FederatedMeshController(std::string site_id,
                            std::string role,
                            std::string parent_addr,
                            std::string wg_iface,
                            const soc_common::CryptoUtils::Ed25519KeyPairPem& signing_kp);

    bool register_peer(const sentinel::nexus::FederatedPeerInfo& peer);

    // Converts a local high-confidence alert into an anonymized, PQC + Ed25519 signed vaccine (zero raw telemetry)
    sentinel::nexus::FederatedVaccinePacket publish_local_vaccine(
        const std::string& attacker_ip,
        const std::string& mitre_id,
        const std::string& threat_category,
        float confidence,
        const std::string& ota_slot = "",
        const std::string& ota_version = "",
        const std::string& ota_sha256 = "");

    // Verifies and ingests remote sibling-site vaccines, returning newly accepted entries
    std::vector<sentinel::nexus::FederatedVaccinePacket> ingest_remote_vaccines(
        const std::vector<sentinel::nexus::FederatedVaccinePacket>& incoming,
        const std::string& fallback_pub_pem = "");

    // Prepares an outbound ML-KEM-768 encapsulated sync payload
    sentinel::nexus::FederationSyncRequest build_outbound_sync_request(uint64_t since_ns);

    // Parent handler: ingests child vaccines and returns collective immunity since since_timestamp_ns
    sentinel::nexus::FederationSyncResponse handle_child_sync(
        const sentinel::nexus::FederationSyncRequest& req,
        std::vector<sentinel::nexus::FederatedVaccinePacket>& out_new_vaccines);

    [[nodiscard]] FederationStatusSnapshot status() const;
    [[nodiscard]] std::vector<sentinel::nexus::FederatedPeerInfo> list_peers() const;
    [[nodiscard]] std::vector<sentinel::nexus::FederatedVaccinePacket> list_vaccines(std::size_t max_count = 100) const;
    [[nodiscard]] std::vector<std::string> active_federated_bans() const;
    [[nodiscard]] bool pqc_kem_ready() const noexcept { return kem_ready_; }
    [[nodiscard]] uint64_t last_remote_sync_ns() const;

private:
    static std::string canonical_vaccine_payload(const sentinel::nexus::FederatedVaccinePacket& pkt);
    [[nodiscard]] std::string detect_tunnel_mode() const;

    std::string site_id_;
    std::string role_;
    std::string parent_addr_;
    std::string wg_iface_;
    soc_common::CryptoUtils::Ed25519KeyPairPem signing_kp_;
    net_guard::crypto::PqcKemEngine kem_;
    bool kem_ready_ = false;

    mutable std::mutex mu_;
    std::unordered_map<std::string, sentinel::nexus::FederatedPeerInfo> peers_;
    std::vector<sentinel::nexus::FederatedVaccinePacket> vaccines_;
    std::unordered_set<std::string> seen_vaccine_ids_;
    std::unordered_set<std::string> seen_dedup_keys_;
    std::unordered_set<std::string> federated_bans_;
    uint64_t vaccine_seq_ = 0;
    uint64_t sync_rounds_ = 0;
    uint64_t last_remote_sync_ns_ = 0;
};

} // namespace sentinel_manager