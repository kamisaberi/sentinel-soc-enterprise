#pragma once

#include <array>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace soc_common {

class CryptoUtils {
public:
    static std::array<uint8_t, 32> sha256_bytes(const void* data, std::size_t len);
    static std::string sha256_hex(const void* data, std::size_t len);
    static std::string sha256_file_hex(const std::filesystem::path& file_path);
    static std::string to_hex(const uint8_t* bytes, std::size_t len);
    static std::vector<uint8_t> from_hex(std::string_view hex);

    struct Ed25519KeyPairPem {
        std::string private_key_pem;
        std::string public_key_pem;
    };

    static Ed25519KeyPairPem generate_ed25519_keypair();
    static std::vector<uint8_t> ed25519_sign(const void* msg, std::size_t len, const std::string& private_key_pem);
    static bool ed25519_verify(const void* msg, std::size_t len,
                               const std::vector<uint8_t>& signature,
                               const std::string& public_key_pem);
};

} // namespace soc_common
