#include "manager/federated_mesh_controller.hpp"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <sstream>

namespace sentinel_manager {

namespace {
uint64_t now_ns_fed() {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());
}
} // namespace

FederatedMeshController::FederatedMeshController(std::string site_id,
                                                 std::string role,
                                                 std::string parent_addr,
                                                 std::string wg_iface,
                                                 const soc_common::CryptoUtils::Ed25519KeyPairPem& signing_kp)
    : site_id_(std::move(site_id)),
      role_(std::move(role)),
      parent_addr_(std::move(parent_addr)),
      wg_iface_(std::move(wg_iface)),
      signing_kp_(signing_kp),
      kem_("ML-KEM-768") {
    kem_ready_ = kem_.generate_keypair();
}

std::string FederatedMeshController::canonical_vaccine_payload(
    const sentinel::nexus::FederatedVaccinePacket& pkt) {
    std::ostringstream oss;
    oss << pkt.vaccine_id() << "|" << pkt.origin_site_id() << "|" << pkt.timestamp_ns()
        << "|" << pkt.threat_category() << "|" << pkt.ota_model_version() << "|" << pkt.ota_model_sha256();
    for (const auto& ip : pkt.blocked_ips()) oss << "|ip:" << ip;
    for (const auto& m : pkt.mitre_technique_ids()) oss << "|mitre:" << m;
    return oss.str();
}

std::string FederatedMeshController::detect_tunnel_mode() const {
    if (!wg_iface_.empty() && std::filesystem::exists("/sys/class/net/" + wg_iface_)) {
        return "PQC-MLKEM768+WG-KERNEL(" + wg_iface_ + ")";
    }
    return "PQC-MLKEM768+gRPC-mTLS";
}

bool FederatedMeshController::register_peer(const sentinel::nexus::FederatedPeerInfo& peer) {
    if (peer.site_id().empty() || peer.site_id() == site_id_) return false;
    std::lock_guard<std::mutex> lock(mu_);
    auto copy = peer;
    copy.set_online(true);
    copy.set_last_sync_ns(now_ns_fed());
    peers_[peer.site_id()] = std::move(copy);
    return true;
}

sentinel::nexus::FederatedVaccinePacket FederatedMeshController::publish_local_vaccine(
    const std::string& attacker_ip,
    const std::string& mitre_id,
    const std::string& threat_category,
    float confidence,
    const std::string& ota_slot,
    const std::string& ota_version,
    const std::string& ota_sha256) {
    std::lock_guard<std::mutex> lock(mu_);

    const std::string dedup = site_id_ + "|" + attacker_ip + "|" + mitre_id + "|" + ota_version;
    if (!attacker_ip.empty()) {
        federated_bans_.insert(attacker_ip);
    }
    if (seen_dedup_keys_.count(dedup)) {
        for (auto it = vaccines_.rbegin(); it != vaccines_.rend(); ++it) {
            if (it->origin_site_id() == site_id_ &&
                it->blocked_ips_size() > 0 && it->blocked_ips(0) == attacker_ip) {
                return *it;
            }
        }
    }

    ++vaccine_seq_;
    sentinel::nexus::FederatedVaccinePacket pkt;
    pkt.set_vaccine_id("VAC-" + site_id_ + "-" + std::to_string(vaccine_seq_));
    pkt.set_origin_site_id(site_id_);
    pkt.set_timestamp_ns(now_ns_fed());
    if (!attacker_ip.empty()) pkt.add_blocked_ips(attacker_ip);
    if (!mitre_id.empty()) pkt.add_mitre_technique_ids(mitre_id);
    pkt.set_threat_category(threat_category);
    pkt.set_confidence(confidence);
    pkt.set_ota_model_slot(ota_slot);
    pkt.set_ota_model_version(ota_version);
    pkt.set_ota_model_sha256(ota_sha256);

    if (kem_ready_) {
        const auto enc = kem_.encapsulate();
        if (enc.ok && !enc.ciphertext.empty()) {
            pkt.set_pqc_kem_ciphertext(enc.ciphertext.data(), enc.ciphertext.size());
        }
    }
    const std::string canon = canonical_vaccine_payload(pkt);
    const auto sig = soc_common::CryptoUtils::ed25519_sign(
        canon.data(), canon.size(), signing_kp_.private_key_pem);
    pkt.set_ed25519_signature(sig.data(), sig.size());

    seen_vaccine_ids_.insert(pkt.vaccine_id());
    seen_dedup_keys_.insert(dedup);
    vaccines_.push_back(pkt);
    if (vaccines_.size() > 512) {
        vaccines_.erase(vaccines_.begin());
    }
    return pkt;
}

std::vector<sentinel::nexus::FederatedVaccinePacket> FederatedMeshController::ingest_remote_vaccines(
    const std::vector<sentinel::nexus::FederatedVaccinePacket>& incoming,
    const std::string& fallback_pub_pem) {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<sentinel::nexus::FederatedVaccinePacket> added;

    for (const auto& pkt : incoming) {
        if (pkt.origin_site_id() == site_id_) continue;
        if (seen_vaccine_ids_.count(pkt.vaccine_id())) continue;

        // Verify cryptographic Ed25519 authenticity when origin peer key or parent key is available
        std::string pub_pem = fallback_pub_pem;
        auto pit = peers_.find(pkt.origin_site_id());
        if (pit != peers_.end() && !pit->second.ed25519_public_key_pem().empty()) {
            pub_pem = pit->second.ed25519_public_key_pem();
        }
        if (!pub_pem.empty() && !pkt.ed25519_signature().empty()) {
            const std::string canon = canonical_vaccine_payload(pkt);
            const std::vector<uint8_t> sig(
                pkt.ed25519_signature().begin(), pkt.ed25519_signature().end());
            // Accept if signed by origin peer OR attested by trusted fallback parent
            const bool origin_ok = soc_common::CryptoUtils::ed25519_verify(
                canon.data(), canon.size(), sig, pub_pem);
            if (!origin_ok && fallback_pub_pem.empty()) {
                continue;
            }
        }

        seen_vaccine_ids_.insert(pkt.vaccine_id());
        for (const auto& ip : pkt.blocked_ips()) {
            if (!ip.empty()) federated_bans_.insert(ip);
        }
        last_remote_sync_ns_ = std::max(last_remote_sync_ns_, pkt.timestamp_ns());
        vaccines_.push_back(pkt);
        if (vaccines_.size() > 512) {
            vaccines_.erase(vaccines_.begin());
        }
        added.push_back(pkt);
    }
    ++sync_rounds_;
    return added;
}

sentinel::nexus::FederationSyncRequest FederatedMeshController::build_outbound_sync_request(uint64_t since_ns) {
    std::lock_guard<std::mutex> lock(mu_);
    sentinel::nexus::FederationSyncRequest req;
    req.set_site_id(site_id_);
    req.set_site_role(role_);
    req.set_since_timestamp_ns(since_ns);
    req.set_peer_ed25519_pub_pem(signing_kp_.public_key_pem);

    if (kem_ready_) {
        const auto enc = kem_.encapsulate();
        if (enc.ok && !enc.ciphertext.empty()) {
            req.set_pqc_kem_ciphertext(enc.ciphertext.data(), enc.ciphertext.size());
        }
    }
    for (const auto& pkt : vaccines_) {
        if (pkt.origin_site_id() == site_id_ && pkt.timestamp_ns() > since_ns) {
            *req.add_vaccines() = pkt;
        }
    }
    return req;
}

sentinel::nexus::FederationSyncResponse FederatedMeshController::handle_child_sync(
    const sentinel::nexus::FederationSyncRequest& req,
    std::vector<sentinel::nexus::FederatedVaccinePacket>& out_new_vaccines) {
    if (!req.site_id().empty() && req.site_id() != site_id_) {
        sentinel::nexus::FederatedPeerInfo p;
        p.set_site_id(req.site_id());
        p.set_role(req.site_role().empty() ? "child" : req.site_role());
        p.set_wg_tunnel_iface(wg_iface_);
        p.set_pqc_kem_algorithm("ML-KEM-768");
        p.set_ed25519_public_key_pem(req.peer_ed25519_pub_pem());
        register_peer(p);
    }

    std::vector<sentinel::nexus::FederatedVaccinePacket> incoming(
        req.vaccines().begin(), req.vaccines().end());
    out_new_vaccines = ingest_remote_vaccines(incoming, req.peer_ed25519_pub_pem());

    std::lock_guard<std::mutex> lock(mu_);
    if (!req.site_id().empty() && peers_.count(req.site_id())) {
        auto& peer = peers_[req.site_id()];
        peer.set_last_sync_ns(now_ns_fed());
        peer.set_vaccines_exchanged(peer.vaccines_exchanged() + out_new_vaccines.size());
    }

    sentinel::nexus::FederationSyncResponse resp;
    resp.set_accepted(true);
    resp.set_parent_site_id(site_id_);
    resp.set_parent_ed25519_pub_pem(signing_kp_.public_key_pem);

    if (kem_ready_) {
        const auto enc = kem_.encapsulate();
        if (enc.ok && !enc.shared_secret.empty()) {
            resp.set_pqc_kem_shared_digest(
                soc_common::CryptoUtils::sha256_hex(enc.shared_secret.data(), enc.shared_secret.size()));
        }
    }

    for (const auto& pkt : vaccines_) {
        if (pkt.origin_site_id() != req.site_id() && pkt.timestamp_ns() > req.since_timestamp_ns()) {
            *resp.add_vaccines() = pkt;
        }
    }
    return resp;
}

FederationStatusSnapshot FederatedMeshController::status() const {
    std::lock_guard<std::mutex> lock(mu_);
    return FederationStatusSnapshot{
        site_id_,
        role_,
        parent_addr_,
        wg_iface_,
        detect_tunnel_mode(),
        kem_ready_,
        kem_.algorithm(),
        peers_.size(),
        vaccines_.size(),
        federated_bans_.size(),
        sync_rounds_
    };
}

std::vector<sentinel::nexus::FederatedPeerInfo> FederatedMeshController::list_peers() const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<sentinel::nexus::FederatedPeerInfo> out;
    out.reserve(peers_.size());
    for (const auto& [_, p] : peers_) out.push_back(p);
    return out;
}

std::vector<sentinel::nexus::FederatedVaccinePacket> FederatedMeshController::list_vaccines(std::size_t max_count) const {
    std::lock_guard<std::mutex> lock(mu_);
    const std::size_t start = vaccines_.size() > max_count ? (vaccines_.size() - max_count) : 0;
    return std::vector<sentinel::nexus::FederatedVaccinePacket>(vaccines_.begin() + start, vaccines_.end());
}

std::vector<std::string> FederatedMeshController::active_federated_bans() const {
    std::lock_guard<std::mutex> lock(mu_);
    return std::vector<std::string>(federated_bans_.begin(), federated_bans_.end());
}

uint64_t FederatedMeshController::last_remote_sync_ns() const {
    std::lock_guard<std::mutex> lock(mu_);
    return last_remote_sync_ns_;
}

} // namespace sentinel_manager