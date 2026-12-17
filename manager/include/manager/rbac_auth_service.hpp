#pragma once

#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>

namespace sentinel_manager {

struct RbacSession {
    std::string token;
    std::string username;
    std::string role; // "Admin", "SOC_L2", "ML_Engineer", "Auditor"
};

class RbacAuthService {
public:
    RbacAuthService();

    // Authenticates user against salted SHA-256 hash and returns a 256-bit random session token
    [[nodiscard]] std::optional<RbacSession> login(const std::string& username, const std::string& password);
    [[nodiscard]] std::optional<RbacSession> validate_token(const std::string& bearer_token) const;
    [[nodiscard]] static bool role_can_execute(const std::string& role, const std::string& permission);

private:
    struct UserRecord {
        std::string username;
        std::string role;
        std::string salt;
        std::string salted_sha256;
    };

    static std::string hash_password(const std::string& salt, const std::string& password);
    static std::string random_token_hex();

    mutable std::mutex mu_;
    std::unordered_map<std::string, UserRecord> users_;
    std::unordered_map<std::string, RbacSession> sessions_;
};

} // namespace sentinel_manager
