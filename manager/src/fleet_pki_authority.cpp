#include "manager/fleet_pki_authority.hpp"

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <fstream>
#include <memory>
#include <sstream>
#include <stdexcept>

namespace sentinel_manager {

namespace {
struct EvpPkeyDeleter { void operator()(EVP_PKEY* p) const { EVP_PKEY_free(p); } };
struct X509Deleter { void operator()(X509* p) const { X509_free(p); } };
struct BioDeleter { void operator()(BIO* p) const { BIO_free(p); } };

std::string bio_to_string(BIO* b) {
    char* p = nullptr;
    long n = BIO_get_mem_data(b, &p);
    return (p && n > 0) ? std::string(p, static_cast<std::size_t>(n)) : std::string();
}

std::string read_file_str(const std::filesystem::path& p) {
    std::ifstream ifs(p, std::ios::binary);
    std::ostringstream ss;
    ss << ifs.rdbuf();
    return ss.str();
}

void write_file_str(const std::filesystem::path& p, const std::string& s) {
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    ofs.write(s.data(), static_cast<std::streamsize>(s.size()));
}

void add_ext(X509* cert, X509* issuer, int nid, const char* value) {
    X509V3_CTX ctx{};
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer, cert, nullptr, nullptr, 0);
    X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &ctx, nid, value);
    if (ext) {
        X509_add_ext(cert, ext, -1);
        X509_EXTENSION_free(ext);
    }
}
} // namespace

FleetPkiAuthority::FleetPkiAuthority(std::filesystem::path certs_dir, std::string server_san_ip)
    : certs_dir_(std::move(certs_dir)), server_san_ip_(std::move(server_san_ip)) {
    std::filesystem::create_directories(certs_dir_);
    ensure_ca_and_server_certs();
}

void FleetPkiAuthority::ensure_ca_and_server_certs() {
    std::lock_guard<std::mutex> lock(mu_);
    const auto ca_crt_path = certs_dir_ / "ca.crt";
    const auto ca_key_path = certs_dir_ / "ca.key";
    const auto srv_crt_path = certs_dir_ / "server.crt";
    const auto srv_key_path = certs_dir_ / "server.key";

    if (std::filesystem::exists(ca_crt_path) && std::filesystem::exists(ca_key_path) &&
        std::filesystem::exists(srv_crt_path) && std::filesystem::exists(srv_key_path)) {
        ca_cert_pem_ = read_file_str(ca_crt_path);
        ca_key_pem_ = read_file_str(ca_key_path);
        server_cert_pem_ = read_file_str(srv_crt_path);
        server_key_pem_ = read_file_str(srv_key_path);
        return;
    }

    // 1. Generate Root CA
    std::unique_ptr<EVP_PKEY, EvpPkeyDeleter> ca_key(EVP_RSA_gen(2048));
    std::unique_ptr<X509, X509Deleter> ca_cert(X509_new());
    X509_set_version(ca_cert.get(), 2);
    ASN1_INTEGER_set(X509_get_serialNumber(ca_cert.get()), 1);
    X509_gmtime_adj(X509_get_notBefore(ca_cert.get()), 0);
    X509_gmtime_adj(X509_get_notAfter(ca_cert.get()), 315360000L);
    X509_set_pubkey(ca_cert.get(), ca_key.get());

    X509_NAME* ca_name = X509_get_subject_name(ca_cert.get());
    X509_NAME_add_entry_by_txt(ca_name, "O", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("Blackbox Sentinel Sovereign SOC"), -1, -1, 0);
    X509_NAME_add_entry_by_txt(ca_name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("Sentinel-Root-CA"), -1, -1, 0);
    X509_set_issuer_name(ca_cert.get(), ca_name);
    add_ext(ca_cert.get(), ca_cert.get(), NID_basic_constraints, "critical,CA:TRUE");
    add_ext(ca_cert.get(), ca_cert.get(), NID_key_usage, "critical,keyCertSign,cRLSign");
    X509_sign(ca_cert.get(), ca_key.get(), EVP_sha256());

    std::unique_ptr<BIO, BioDeleter> ca_c_bio(BIO_new(BIO_s_mem()));
    std::unique_ptr<BIO, BioDeleter> ca_k_bio(BIO_new(BIO_s_mem()));
    PEM_write_bio_X509(ca_c_bio.get(), ca_cert.get());
    PEM_write_bio_PrivateKey(ca_k_bio.get(), ca_key.get(), nullptr, nullptr, 0, nullptr, nullptr);
    ca_cert_pem_ = bio_to_string(ca_c_bio.get());
    ca_key_pem_ = bio_to_string(ca_k_bio.get());

    // 2. Generate SAN-bound Manager Server Certificate
    std::unique_ptr<EVP_PKEY, EvpPkeyDeleter> srv_key(EVP_RSA_gen(2048));
    std::unique_ptr<X509, X509Deleter> srv_cert(X509_new());
    X509_set_version(srv_cert.get(), 2);
    ASN1_INTEGER_set(X509_get_serialNumber(srv_cert.get()), 2);
    X509_gmtime_adj(X509_get_notBefore(srv_cert.get()), 0);
    X509_gmtime_adj(X509_get_notAfter(srv_cert.get()), 63072000L);
    X509_set_pubkey(srv_cert.get(), srv_key.get());

    X509_NAME* srv_name = X509_get_subject_name(srv_cert.get());
    X509_NAME_add_entry_by_txt(srv_name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("sentinel-manager.local"), -1, -1, 0);
    X509_set_issuer_name(srv_cert.get(), ca_name);
    const std::string san = "DNS:sentinel-manager.local,IP:127.0.0.1,IP:" + server_san_ip_;
    add_ext(srv_cert.get(), ca_cert.get(), NID_subject_alt_name, san.c_str());
    add_ext(srv_cert.get(), ca_cert.get(), NID_ext_key_usage, "serverAuth");
    X509_sign(srv_cert.get(), ca_key.get(), EVP_sha256());

    std::unique_ptr<BIO, BioDeleter> s_c_bio(BIO_new(BIO_s_mem()));
    std::unique_ptr<BIO, BioDeleter> s_k_bio(BIO_new(BIO_s_mem()));
    PEM_write_bio_X509(s_c_bio.get(), srv_cert.get());
    PEM_write_bio_PrivateKey(s_k_bio.get(), srv_key.get(), nullptr, nullptr, 0, nullptr, nullptr);
    server_cert_pem_ = bio_to_string(s_c_bio.get());
    server_key_pem_ = bio_to_string(s_k_bio.get());

    write_file_str(ca_crt_path, ca_cert_pem_);
    write_file_str(ca_key_path, ca_key_pem_);
    write_file_str(srv_crt_path, server_cert_pem_);
    write_file_str(srv_key_path, server_key_pem_);
}

IssuedCertificate FleetPkiAuthority::issue_client_certificate(const std::string& node_id) {
    std::lock_guard<std::mutex> lock(mu_);
    std::unique_ptr<BIO, BioDeleter> ca_c_bio(BIO_new_mem_buf(ca_cert_pem_.data(), static_cast<int>(ca_cert_pem_.size())));
    std::unique_ptr<BIO, BioDeleter> ca_k_bio(BIO_new_mem_buf(ca_key_pem_.data(), static_cast<int>(ca_key_pem_.size())));
    std::unique_ptr<X509, X509Deleter> ca_cert(PEM_read_bio_X509(ca_c_bio.get(), nullptr, nullptr, nullptr));
    std::unique_ptr<EVP_PKEY, EvpPkeyDeleter> ca_key(PEM_read_bio_PrivateKey(ca_k_bio.get(), nullptr, nullptr, nullptr));
    if (!ca_cert || !ca_key) {
        throw std::runtime_error("CA cert/key unavailable for signing client cert");
    }

    std::unique_ptr<EVP_PKEY, EvpPkeyDeleter> cli_key(EVP_RSA_gen(2048));
    std::unique_ptr<X509, X509Deleter> cli_cert(X509_new());
    X509_set_version(cli_cert.get(), 2);
    ASN1_INTEGER_set(X509_get_serialNumber(cli_cert.get()), static_cast<long>(std::hash<std::string>{}(node_id) & 0x7FFFFFFF) + 10);
    X509_gmtime_adj(X509_get_notBefore(cli_cert.get()), 0);
    X509_gmtime_adj(X509_get_notAfter(cli_cert.get()), 63072000L);
    X509_set_pubkey(cli_cert.get(), cli_key.get());

    X509_NAME* cli_name = X509_get_subject_name(cli_cert.get());
    X509_NAME_add_entry_by_txt(cli_name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(node_id.c_str()), -1, -1, 0);
    X509_set_issuer_name(cli_cert.get(), X509_get_subject_name(ca_cert.get()));
    add_ext(cli_cert.get(), ca_cert.get(), NID_ext_key_usage, "clientAuth");
    X509_sign(cli_cert.get(), ca_key.get(), EVP_sha256());

    std::unique_ptr<BIO, BioDeleter> cc_bio(BIO_new(BIO_s_mem()));
    std::unique_ptr<BIO, BioDeleter> ck_bio(BIO_new(BIO_s_mem()));
    PEM_write_bio_X509(cc_bio.get(), cli_cert.get());
    PEM_write_bio_PrivateKey(ck_bio.get(), cli_key.get(), nullptr, nullptr, 0, nullptr, nullptr);

    return IssuedCertificate{bio_to_string(cc_bio.get()), bio_to_string(ck_bio.get()), ca_cert_pem_};
}

bool FleetPkiAuthority::verify_cert_against_ca(const std::string& cert_pem) const {
    std::lock_guard<std::mutex> lock(mu_);
    std::unique_ptr<BIO, BioDeleter> ca_bio(BIO_new_mem_buf(ca_cert_pem_.data(), static_cast<int>(ca_cert_pem_.size())));
    std::unique_ptr<BIO, BioDeleter> c_bio(BIO_new_mem_buf(cert_pem.data(), static_cast<int>(cert_pem.size())));
    std::unique_ptr<X509, X509Deleter> ca(PEM_read_bio_X509(ca_bio.get(), nullptr, nullptr, nullptr));
    std::unique_ptr<X509, X509Deleter> cert(PEM_read_bio_X509(c_bio.get(), nullptr, nullptr, nullptr));
    if (!ca || !cert) return false;
    std::unique_ptr<EVP_PKEY, EvpPkeyDeleter> ca_pub(X509_get_pubkey(ca.get()));
    return ca_pub && (X509_verify(cert.get(), ca_pub.get()) == 1);
}

std::string FleetPkiAuthority::ca_cert_pem() const { std::lock_guard<std::mutex> l(mu_); return ca_cert_pem_; }
std::string FleetPkiAuthority::server_cert_pem() const { std::lock_guard<std::mutex> l(mu_); return server_cert_pem_; }
std::string FleetPkiAuthority::server_key_pem() const { std::lock_guard<std::mutex> l(mu_); return server_key_pem_; }

} // namespace sentinel_manager
