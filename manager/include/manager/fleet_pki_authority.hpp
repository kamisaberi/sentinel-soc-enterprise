#pragma once

#include <filesystem>
#include <mutex>
#include <string>

namespace sentinel_manager {

struct IssuedCertificate {
    std::string cert_pem;
    std::string key_pem;
    std::string ca_cert_pem;
};

class FleetPkiAuthority {
public:
    explicit FleetPkiAuthority(std::filesystem::path certs_dir, std::string server_san_ip = "10.50.0.10");

    // Ensures Root CA and Manager Server cert/key exist on disk
    void ensure_ca_and_server_certs();

    // Signs a unique X.509 client certificate for an enrolled Sentinel Agent
    [[nodiscard]] IssuedCertificate issue_client_certificate(const std::string& node_id);

    [[nodiscard]] std::string ca_cert_pem() const;
    [[nodiscard]] std::string server_cert_pem() const;
    [[nodiscard]] std::string server_key_pem() const;
    [[nodiscard]] bool verify_cert_against_ca(const std::string& cert_pem) const;

private:
    std::filesystem::path certs_dir_;
    std::string server_san_ip_;
    mutable std::mutex mu_;
    std::string ca_cert_pem_;
    std::string ca_key_pem_;
    std::string server_cert_pem_;
    std::string server_key_pem_;
};

} // namespace sentinel_manager
