#include "soc_common/crypto_mtls.hpp"

#include <fstream>
#include <iomanip>
#include <memory>
#include <sstream>
#include <stdexcept>

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

namespace soc_common {

namespace {
struct EvpPkeyDeleter { void operator()(EVP_PKEY* p) const { EVP_PKEY_free(p); } };
struct EvpPkeyCtxDeleter { void operator()(EVP_PKEY_CTX* p) const { EVP_PKEY_CTX_free(p); } };
struct EvpMdCtxDeleter { void operator()(EVP_MD_CTX* p) const { EVP_MD_CTX_free(p); } };
struct BioDeleter { void operator()(BIO* p) const { BIO_free(p); } };
} // namespace

std::array<uint8_t, 32> CryptoUtils::sha256_bytes(const void* data, std::size_t len) {
    std::array<uint8_t, 32> out{};
    unsigned int out_len = 0;
    if (EVP_Digest(data, len, out.data(), &out_len, EVP_sha256(), nullptr) != 1 || out_len != 32) {
        throw std::runtime_error("OpenSSL EVP_Digest(SHA256) failed");
    }
    return out;
}

std::string CryptoUtils::to_hex(const uint8_t* bytes, std::size_t len) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (std::size_t i = 0; i < len; ++i) {
        oss << std::setw(2) << static_cast<unsigned int>(bytes[i]);
    }
    return oss.str();
}

std::vector<uint8_t> CryptoUtils::from_hex(std::string_view hex) {
    if (hex.size() % 2 != 0) {
        throw std::invalid_argument("Invalid hex string length");
    }
    std::vector<uint8_t> out;
    out.reserve(hex.size() / 2);
    auto nibble = [](char c) -> uint8_t {
        if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(10 + (c - 'a'));
        if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(10 + (c - 'A'));
        throw std::invalid_argument("Invalid hex character");
    };
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        out.push_back(static_cast<uint8_t>((nibble(hex[i]) << 4) | nibble(hex[i + 1])));
    }
    return out;
}

std::string CryptoUtils::sha256_hex(const void* data, std::size_t len) {
    auto b = sha256_bytes(data, len);
    return to_hex(b.data(), b.size());
}

std::string CryptoUtils::sha256_file_hex(const std::filesystem::path& file_path) {
    std::ifstream ifs(file_path, std::ios::binary);
    if (!ifs) {
        throw std::runtime_error("Unable to open file for SHA-256: " + file_path.string());
    }
    std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter> ctx(EVP_MD_CTX_new());
    if (!ctx || EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1) {
        throw std::runtime_error("EVP_DigestInit_ex failed");
    }
    std::array<char, 65536> buf{};
    while (ifs.good()) {
        ifs.read(buf.data(), static_cast<std::streamsize>(buf.size()));
        const auto count = ifs.gcount();
        if (count > 0) {
            if (EVP_DigestUpdate(ctx.get(), buf.data(), static_cast<std::size_t>(count)) != 1) {
                throw std::runtime_error("EVP_DigestUpdate failed");
            }
        }
    }
    std::array<uint8_t, 32> digest{};
    unsigned int dlen = 0;
    if (EVP_DigestFinal_ex(ctx.get(), digest.data(), &dlen) != 1 || dlen != 32) {
        throw std::runtime_error("EVP_DigestFinal_ex failed");
    }
    return to_hex(digest.data(), digest.size());
}

CryptoUtils::Ed25519KeyPairPem CryptoUtils::generate_ed25519_keypair() {
    std::unique_ptr<EVP_PKEY_CTX, EvpPkeyCtxDeleter> pctx(EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr));
    if (!pctx || EVP_PKEY_keygen_init(pctx.get()) <= 0) {
        throw std::runtime_error("Ed25519 keygen init failed");
    }
    EVP_PKEY* raw_key = nullptr;
    if (EVP_PKEY_keygen(pctx.get(), &raw_key) <= 0 || !raw_key) {
        throw std::runtime_error("Ed25519 keygen failed");
    }
    std::unique_ptr<EVP_PKEY, EvpPkeyDeleter> key(raw_key);

    auto bio_to_str = [](BIO* b) -> std::string {
        char* ptr = nullptr;
        long len = BIO_get_mem_data(b, &ptr);
        return (ptr && len > 0) ? std::string(ptr, static_cast<std::size_t>(len)) : std::string();
    };

    std::unique_ptr<BIO, BioDeleter> priv_bio(BIO_new(BIO_s_mem()));
    std::unique_ptr<BIO, BioDeleter> pub_bio(BIO_new(BIO_s_mem()));
    if (!priv_bio || !pub_bio ||
        PEM_write_bio_PrivateKey(priv_bio.get(), key.get(), nullptr, nullptr, 0, nullptr, nullptr) != 1 ||
        PEM_write_bio_PUBKEY(pub_bio.get(), key.get()) != 1) {
        throw std::runtime_error("Failed to serialize Ed25519 keypair to PEM");
    }

    return Ed25519KeyPairPem{bio_to_str(priv_bio.get()), bio_to_str(pub_bio.get())};
}

std::vector<uint8_t> CryptoUtils::ed25519_sign(const void* msg, std::size_t len, const std::string& private_key_pem) {
    std::unique_ptr<BIO, BioDeleter> bio(BIO_new_mem_buf(private_key_pem.data(), static_cast<int>(private_key_pem.size())));
    std::unique_ptr<EVP_PKEY, EvpPkeyDeleter> pkey(PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr));
    if (!pkey) {
        throw std::runtime_error("Invalid Ed25519 private key PEM");
    }

    std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter> mdctx(EVP_MD_CTX_new());
    if (!mdctx || EVP_DigestSignInit(mdctx.get(), nullptr, nullptr, nullptr, pkey.get()) != 1) {
        throw std::runtime_error("EVP_DigestSignInit failed");
    }
    std::size_t sig_len = 0;
    if (EVP_DigestSign(mdctx.get(), nullptr, &sig_len, static_cast<const unsigned char*>(msg), len) != 1) {
        throw std::runtime_error("EVP_DigestSign sizing failed");
    }
    std::vector<uint8_t> sig(sig_len);
    if (EVP_DigestSign(mdctx.get(), sig.data(), &sig_len, static_cast<const unsigned char*>(msg), len) != 1) {
        throw std::runtime_error("EVP_DigestSign failed");
    }
    sig.resize(sig_len);
    return sig;
}

bool CryptoUtils::ed25519_verify(const void* msg, std::size_t len,
                                 const std::vector<uint8_t>& signature,
                                 const std::string& public_key_pem) {
    std::unique_ptr<BIO, BioDeleter> bio(BIO_new_mem_buf(public_key_pem.data(), static_cast<int>(public_key_pem.size())));
    std::unique_ptr<EVP_PKEY, EvpPkeyDeleter> pkey(PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr));
    if (!pkey) {
        return false;
    }

    std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter> mdctx(EVP_MD_CTX_new());
    if (!mdctx || EVP_DigestVerifyInit(mdctx.get(), nullptr, nullptr, nullptr, pkey.get()) != 1) {
        return false;
    }
    return EVP_DigestVerify(mdctx.get(), signature.data(), signature.size(),
                            static_cast<const unsigned char*>(msg), len) == 1;
}

} // namespace soc_common
