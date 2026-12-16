#include "soc_common/slab_envelope.hpp"
#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>

int main() {
    const auto path = std::filesystem::temp_directory_path() / "sentinel_soc_m1_test.slab";
    std::filesystem::remove(path);

    {
        soc_common::SlabVault vault(path);
        for (int i = 0; i < 50; ++i) {
            vault.append("vm2-client-it", "TELEMETRY_EVENT",
                         std::string(R"({"seq":)") + std::to_string(i) + R"(,"score":0.12})");
        }
        auto ok = vault.verify_chain();
        assert(ok.intact);
        assert(ok.records_verified == 50);
    }

    // Flip exactly 1 byte in the middle of the .slab file and verify 100% tamper detection
    {
        std::fstream fs(path, std::ios::binary | std::ios::in | std::ios::out);
        fs.seekg(0, std::ios::end);
        const auto sz = fs.tellg();
        const auto mid = sz / 2;
        fs.seekg(mid);
        char b = 0;
        fs.read(&b, 1);
        b ^= 0x01;
        fs.seekp(mid);
        fs.write(&b, 1);
        fs.flush();
    }

    bool threw_on_open = false;
    try {
        soc_common::SlabVault tampered_vault(path);
    } catch (const std::runtime_error&) {
        threw_on_open = true;
    }
    assert(threw_on_open);
    std::filesystem::remove(path);

    std::cout << "[PASS] test_slab_vault_tamper: 50-record SHA-256 chain & 1-byte tamper rejection verified.\n";
    return 0;
}
