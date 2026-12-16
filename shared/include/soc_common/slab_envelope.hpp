#pragma once

#include <array>
#include <cstdint>
#include <filesystem>
#include <mutex>
#include <string>
#include <vector>

namespace soc_common {

struct SlabRecord {
    uint64_t sequence = 0;
    uint64_t timestamp_ns = 0;
    std::string node_id;
    std::string event_type;
    std::string json_payload;
    std::array<uint8_t, 32> prev_sha256{};
    std::array<uint8_t, 32> record_sha256{};
};

struct SlabAuditResult {
    bool intact = false;
    uint64_t records_verified = 0;
    uint64_t failed_sequence = 0;
    std::string head_sha256_hex;
    std::string diagnostic;
};

class SlabVault {
public:
    explicit SlabVault(std::filesystem::path slab_file_path);

    SlabRecord append(const std::string& node_id,
                      const std::string& event_type,
                      const std::string& json_payload,
                      uint64_t timestamp_ns = 0);

    [[nodiscard]] SlabAuditResult verify_chain() const;
    [[nodiscard]] std::vector<SlabRecord> read_all(std::size_t max_records = 0) const;
    [[nodiscard]] std::string head_hash_hex() const;
    [[nodiscard]] uint64_t record_count() const;

private:
    static std::array<uint8_t, 32> compute_record_hash(const SlabRecord& rec);
    void recover_head_state();

    std::filesystem::path file_path_;
    mutable std::mutex mu_;
    uint64_t next_seq_ = 1;
    std::array<uint8_t, 32> head_hash_{};
};

} // namespace soc_common
