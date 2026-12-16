#include "soc_common/slab_envelope.hpp"
#include "soc_common/crypto_mtls.hpp"

#include <chrono>
#include <cstring>
#include <fstream>
#include <stdexcept>

namespace soc_common {

namespace {
constexpr std::array<char, 8> kSlabMagic = {'S', 'L', 'A', 'B', 'S', 'O', 'C', '2'};
constexpr uint32_t kSlabVersion = 2;

void append_bytes(std::vector<uint8_t>& buf, const void* ptr, std::size_t n) {
    const auto* b = static_cast<const uint8_t*>(ptr);
    buf.insert(buf.end(), b, b + n);
}

template <typename T>
bool read_pod(std::ifstream& ifs, T& val) {
    return static_cast<bool>(ifs.read(reinterpret_cast<char*>(&val), sizeof(T)));
}

template <typename T>
void write_pod(std::ofstream& ofs, const T& val) {
    ofs.write(reinterpret_cast<const char*>(&val), sizeof(T));
}
} // namespace

SlabVault::SlabVault(std::filesystem::path slab_file_path)
    : file_path_(std::move(slab_file_path)) {
    if (file_path_.has_parent_path()) {
        std::filesystem::create_directories(file_path_.parent_path());
    }
    recover_head_state();
}

std::array<uint8_t, 32> SlabVault::compute_record_hash(const SlabRecord& rec) {
    std::vector<uint8_t> canonical;
    canonical.reserve(128 + rec.node_id.size() + rec.event_type.size() + rec.json_payload.size());
    append_bytes(canonical, kSlabMagic.data(), kSlabMagic.size());
    append_bytes(canonical, &kSlabVersion, sizeof(kSlabVersion));
    append_bytes(canonical, &rec.sequence, sizeof(rec.sequence));
    append_bytes(canonical, &rec.timestamp_ns, sizeof(rec.timestamp_ns));
    const uint32_t nlen = static_cast<uint32_t>(rec.node_id.size());
    const uint32_t tlen = static_cast<uint32_t>(rec.event_type.size());
    const uint32_t plen = static_cast<uint32_t>(rec.json_payload.size());
    append_bytes(canonical, &nlen, sizeof(nlen));
    append_bytes(canonical, rec.node_id.data(), nlen);
    append_bytes(canonical, &tlen, sizeof(tlen));
    append_bytes(canonical, rec.event_type.data(), tlen);
    append_bytes(canonical, &plen, sizeof(plen));
    append_bytes(canonical, rec.json_payload.data(), plen);
    append_bytes(canonical, rec.prev_sha256.data(), rec.prev_sha256.size());
    return CryptoUtils::sha256_bytes(canonical.data(), canonical.size());
}

void SlabVault::recover_head_state() {
    head_hash_.fill(0);
    next_seq_ = 1;
    if (!std::filesystem::exists(file_path_) || std::filesystem::file_size(file_path_) == 0) {
        return;
    }
    auto audit = verify_chain();
    if (!audit.intact) {
        throw std::runtime_error("Corrupted or tampered .slab vault on open: " + audit.diagnostic);
    }
    auto recs = read_all();
    if (!recs.empty()) {
        next_seq_ = recs.back().sequence + 1;
        head_hash_ = recs.back().record_sha256;
    }
}

SlabRecord SlabVault::append(const std::string& node_id,
                             const std::string& event_type,
                             const std::string& json_payload,
                             uint64_t timestamp_ns) {
    std::lock_guard<std::mutex> lock(mu_);
    if (timestamp_ns == 0) {
        timestamp_ns = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count());
    }

    SlabRecord rec;
    rec.sequence = next_seq_;
    rec.timestamp_ns = timestamp_ns;
    rec.node_id = node_id;
    rec.event_type = event_type;
    rec.json_payload = json_payload;
    rec.prev_sha256 = head_hash_;
    rec.record_sha256 = compute_record_hash(rec);

    std::ofstream ofs(file_path_, std::ios::binary | std::ios::app);
    if (!ofs) {
        throw std::runtime_error("Failed to open .slab vault for append: " + file_path_.string());
    }

    ofs.write(kSlabMagic.data(), static_cast<std::streamsize>(kSlabMagic.size()));
    write_pod(ofs, kSlabVersion);
    write_pod(ofs, rec.sequence);
    write_pod(ofs, rec.timestamp_ns);
    const uint32_t nlen = static_cast<uint32_t>(rec.node_id.size());
    const uint32_t tlen = static_cast<uint32_t>(rec.event_type.size());
    const uint32_t plen = static_cast<uint32_t>(rec.json_payload.size());
    write_pod(ofs, nlen);
    ofs.write(rec.node_id.data(), static_cast<std::streamsize>(nlen));
    write_pod(ofs, tlen);
    ofs.write(rec.event_type.data(), static_cast<std::streamsize>(tlen));
    write_pod(ofs, plen);
    ofs.write(rec.json_payload.data(), static_cast<std::streamsize>(plen));
    ofs.write(reinterpret_cast<const char*>(rec.prev_sha256.data()), 32);
    ofs.write(reinterpret_cast<const char*>(rec.record_sha256.data()), 32);
    ofs.flush();
    if (!ofs.good()) {
        throw std::runtime_error("Failed flushing .slab record to disk");
    }

    head_hash_ = rec.record_sha256;
    ++next_seq_;
    return rec;
}

SlabAuditResult SlabVault::verify_chain() const {
    std::lock_guard<std::mutex> lock(mu_);
    SlabAuditResult res;
    std::array<uint8_t, 32> expected_prev{};
    expected_prev.fill(0);

    if (!std::filesystem::exists(file_path_)) {
        res.intact = true;
        res.head_sha256_hex = CryptoUtils::to_hex(expected_prev.data(), 32);
        res.diagnostic = "Empty vault";
        return res;
    }

    std::ifstream ifs(file_path_, std::ios::binary);
    if (!ifs) {
        res.intact = false;
        res.diagnostic = "Cannot open .slab file";
        return res;
    }

    uint64_t expected_seq = 1;
    while (ifs.peek() != std::char_traits<char>::eof()) {
        std::array<char, 8> magic{};
        if (!ifs.read(magic.data(), 8) || magic != kSlabMagic) {
            res.intact = false;
            res.failed_sequence = expected_seq;
            res.diagnostic = "Magic header mismatch (tampering or corruption)";
            return res;
        }
        uint32_t version = 0;
        if (!read_pod(ifs, version) || version != kSlabVersion) {
            res.intact = false;
            res.failed_sequence = expected_seq;
            res.diagnostic = "Unsupported or corrupted .slab version";
            return res;
        }

        SlabRecord rec;
        uint32_t nlen = 0, tlen = 0, plen = 0;
        if (!read_pod(ifs, rec.sequence) || !read_pod(ifs, rec.timestamp_ns) || !read_pod(ifs, nlen)) {
            res.intact = false;
            res.failed_sequence = expected_seq;
            res.diagnostic = "Truncated record header";
            return res;
        }
        if (nlen > 4096) {
            res.intact = false;
            res.failed_sequence = expected_seq;
            res.diagnostic = "Corrupted node_id length";
            return res;
        }
        rec.node_id.resize(nlen);
        if (!ifs.read(rec.node_id.data(), static_cast<std::streamsize>(nlen)) || !read_pod(ifs, tlen) || tlen > 4096) {
            res.intact = false;
            res.failed_sequence = expected_seq;
            res.diagnostic = "Truncated or corrupted event_type";
            return res;
        }
        rec.event_type.resize(tlen);
        if (!ifs.read(rec.event_type.data(), static_cast<std::streamsize>(tlen)) || !read_pod(ifs, plen) || plen > 16U * 1024U * 1024U) {
            res.intact = false;
            res.failed_sequence = expected_seq;
            res.diagnostic = "Truncated or oversized payload";
            return res;
        }
        rec.json_payload.resize(plen);
        if (!ifs.read(rec.json_payload.data(), static_cast<std::streamsize>(plen)) ||
            !ifs.read(reinterpret_cast<char*>(rec.prev_sha256.data()), 32) ||
            !ifs.read(reinterpret_cast<char*>(rec.record_sha256.data()), 32)) {
            res.intact = false;
            res.failed_sequence = expected_seq;
            res.diagnostic = "Truncated payload or cryptographic hash trailer";
            return res;
        }

        if (rec.sequence != expected_seq) {
            res.intact = false;
            res.failed_sequence = expected_seq;
            res.diagnostic = "Sequence discontinuity detected";
            return res;
        }
        if (rec.prev_sha256 != expected_prev) {
            res.intact = false;
            res.failed_sequence = expected_seq;
            res.diagnostic = "Broken cryptographic hash chain (prev_sha256 mismatch)";
            return res;
        }
        const auto recomputed = compute_record_hash(rec);
        if (recomputed != rec.record_sha256) {
            res.intact = false;
            res.failed_sequence = expected_seq;
            res.diagnostic = "SHA-256 record integrity violation (1-byte tamper detected)";
            return res;
        }

        expected_prev = rec.record_sha256;
        ++res.records_verified;
        ++expected_seq;
    }

    res.intact = true;
    res.head_sha256_hex = CryptoUtils::to_hex(expected_prev.data(), 32);
    res.diagnostic = "Cryptographic chain verified intact";
    return res;
}

std::vector<SlabRecord> SlabVault::read_all(std::size_t max_records) const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<SlabRecord> out;
    std::ifstream ifs(file_path_, std::ios::binary);
    if (!ifs) return out;

    while (ifs.peek() != std::char_traits<char>::eof()) {
        std::array<char, 8> magic{};
        uint32_t version = 0, nlen = 0, tlen = 0, plen = 0;
        SlabRecord rec;
        if (!ifs.read(magic.data(), 8) || magic != kSlabMagic ||
            !read_pod(ifs, version) || version != kSlabVersion ||
            !read_pod(ifs, rec.sequence) || !read_pod(ifs, rec.timestamp_ns) ||
            !read_pod(ifs, nlen)) {
            break;
        }
        rec.node_id.resize(nlen);
        if (!ifs.read(rec.node_id.data(), static_cast<std::streamsize>(nlen)) || !read_pod(ifs, tlen)) break;
        rec.event_type.resize(tlen);
        if (!ifs.read(rec.event_type.data(), static_cast<std::streamsize>(tlen)) || !read_pod(ifs, plen)) break;
        rec.json_payload.resize(plen);
        if (!ifs.read(rec.json_payload.data(), static_cast<std::streamsize>(plen)) ||
            !ifs.read(reinterpret_cast<char*>(rec.prev_sha256.data()), 32) ||
            !ifs.read(reinterpret_cast<char*>(rec.record_sha256.data()), 32)) {
            break;
        }
        out.push_back(std::move(rec));
        if (max_records > 0 && out.size() >= max_records) break;
    }
    return out;
}

std::string SlabVault::head_hash_hex() const {
    std::lock_guard<std::mutex> lock(mu_);
    return CryptoUtils::to_hex(head_hash_.data(), 32);
}

uint64_t SlabVault::record_count() const {
    std::lock_guard<std::mutex> lock(mu_);
    return next_seq_ - 1;
}

} // namespace soc_common
