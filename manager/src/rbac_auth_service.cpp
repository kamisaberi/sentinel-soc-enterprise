#include "manager/rbac_auth_service.hpp"
#include "soc_common/crypto_mtls.hpp"

#include <openssl/rand.h>
#include <array>

namespace sentinel_manager {

std::string RbacAuthService::hash_password(const std::string& salt, const std::string& password) {
    const std::string combined = salt + ":" + password;
    return soc_common::CryptoUtils::sha256_hex(combined.data(), combined.size());
}

std::string RbacAuthService::random_token_hex() {
    std::array<uint8_t, 32> buf{};
    (void)RAND_bytes(buf.data(), static_cast<int>(buf.size()));
    return soc_common::CryptoUtils::to_hex(buf.data(), buf.size());
}

RbacAuthService::RbacAuthService() {
    auto add = [&](const std::string& u, const std::string& role, const std::string& pw) {
        const std::string salt = "sentinel-soc-" + u;
        users_[u] = UserRecord{u, role, salt, hash_password(salt, pw)};
    };
    add("admin", "Admin", "SentinelAdmin!2026");
    add("analyst", "SOC_L2", "SentinelSOC!2026");
    add("mlops", "ML_Engineer", "SentinelForge!2026");
    add("auditor", "Auditor", "SentinelAudit!2026");
}

std::optional<RbacSession> RbacAuthService::login(const std::string& username, const std::string& password) {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = users_.find(username);
    if (it == users_.end()) return std::nullopt;
    if (hash_password(it->second.salt, password) != it->second.salted_sha256) return std::nullopt;

    RbacSession sess{random_token_hex(), it->second.username, it->second.role};
    sessions_[sess.token] = sess;
    return sess;
}

std::optional<RbacSession> RbacAuthService::validate_token(const std::string& bearer_token) const {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = sessions_.find(bearer_token);
    if (it == sessions_.end()) return std::nullopt;
    return it->second;
}

bool RbacAuthService::role_can_execute(const std::string& role, const std::string& permission) {
    if (role == "Admin") return true;
    if (role == "SOC_L2") {
        return permission == "read" || permission == "copilot" || permission == "export" || permission == "triage";
    }
    if (role == "ML_Engineer") {
        return permission == "read" || permission == "forge" || permission == "ota";
    }
    if (role == "Auditor") {
        return permission == "read" || permission == "export";
    }
    return false;
}

} // namespace sentinel_manager
