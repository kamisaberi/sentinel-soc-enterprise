#include "soc_common/crypto_mtls.hpp"
#include <cassert>
#include <iostream>

int main() {
    auto kp = soc_common::CryptoUtils::generate_ed25519_keypair();
    std::string manifest = R"({"model":"anomaly_bvae_ov","version":"v1.0.0","precision":"FP32"})";
    auto sig = soc_common::CryptoUtils::ed25519_sign(manifest.data(), manifest.size(), kp.private_key_pem);
    assert(sig.size() == 64);
    assert(soc_common::CryptoUtils::ed25519_verify(manifest.data(), manifest.size(), sig, kp.public_key_pem));

    // Mutate 1 byte -> verification MUST fail
    manifest[10] ^= 0x01;
    assert(!soc_common::CryptoUtils::ed25519_verify(manifest.data(), manifest.size(), sig, kp.public_key_pem));

    std::cout << "[PASS] test_crypto_mtls: Ed25519 signing & 1-byte tamper rejection verified.\n";
    return 0;
}
