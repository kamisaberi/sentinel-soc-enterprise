#include "soc_common/tpm_ima_attestation.hpp"

#include <nlohmann/json.hpp>
#include <sys/utsname.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <sstream>

namespace soc_common {

namespace {
uint64_t now_ns_att() {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());
}

std::string read_trimmed_file(const std::filesystem::path& p) {
    std::ifstream ifs(p);
    if (!ifs) return "";
    std::string line;
    std::getline(ifs, line);
    while (!line.empty() && (line.back() == '\n' || line.back() == '\r' || line.back() == ' ')) {
        line.pop_back();
    }
    return line;
}

std::string read_pcr_sysfs_or_sealed(int pcr_idx, const std::string& seed_tag, const std::string& extra) {
    const std::filesystem::path pcr_path =
        "/sys/class/tpm/tpm0/pcr-sha256/" + std::to_string(pcr_idx);
    const std::string raw = read_trimmed_file(pcr_path);
    if (raw.size() >= 64) {
        std::string lower = raw.substr(0, 64);
        std::transform(lower.begin(), lower.end(), lower.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        return lower;
    }
    const std::string material = "PCR" + std::to_string(pcr_idx) + ":" + seed_tag + ":" + extra;
    return CryptoUtils::sha256_hex(material.data(), material.size());
}

std::string canonical_quote_string(const std::string& node_id,
                                   const std::string& mode,
                                   const std::string& kernel_ver,
                                   const std::string& machine_uuid,
                                   const std::string& pcr0,
                                   const std::string& pcr2,
                                   const std::string& pcr10,
                                   const std::string& ima_digest,
                                   uint64_t ima_entries,
                                   uint64_t ima_violations,
                                   uint64_t ts_ns) {
    std::ostringstream oss;
    oss << node_id << "|" << mode << "|" << kernel_ver << "|" << machine_uuid
        << "|" << pcr0 << "|" << pcr2 << "|" << pcr10 << "|" << ima_digest
        << "|" << ima_entries << "|" << ima_violations << "|" << ts_ns;
    return oss.str();
}
} // namespace

sentinel::nexus::RegistrationRequest AttestationCollector::collect_local_evidence(
    const std::string& node_id,
    const std::string& nic_interface,
    const std::string& cohort,
    const CryptoUtils::Ed25519KeyPairPem& node_attestation_kp) {
    namespace fs = std::filesystem;

    utsname uts{};
    std::string kernel_ver = "unknown";
    if (::uname(&uts) == 0) {
        kernel_ver = uts.release;
    }

    std::string machine_uuid = read_trimmed_file("/sys/class/dmi/id/product_uuid");
    if (machine_uuid.empty()) machine_uuid = read_trimmed_file("/etc/machine-id");
    if (machine_uuid.empty()) machine_uuid = "uuid-" + node_id;

    const std::string sys_vendor = read_trimmed_file("/sys/class/dmi/id/sys_vendor");
    const bool has_tpm_dev = fs::exists("/dev/tpmrm0") || fs::exists("/sys/class/tpm/tpm0");
    const bool is_virtual = (sys_vendor.find("VMware") != std::string::npos ||
                             sys_vendor.find("QEMU") != std::string::npos ||
                             fs::exists("/dev/tpmrm0"));

    auto dev_type = sentinel::nexus::DEVICE_DMI_FALLBACK;
    std::string att_mode = "DMI_IMA_SEAL";
    if (has_tpm_dev) {
        dev_type = is_virtual ? sentinel::nexus::DEVICE_VIRTUAL_TPM : sentinel::nexus::DEVICE_PHYSICAL_TPM2;
        att_mode = is_virtual ? "VTPM_IMA" : "TPM2_HW";
    }

    // Read Linux IMA runtime measurements & violations if accessible
    uint64_t ima_entries = 0;
    uint64_t ima_violations = 0;
    std::string ima_digest;
    {
        const std::string viol_str = read_trimmed_file("/sys/kernel/security/ima/violations");
        if (!viol_str.empty()) {
            try { ima_violations = std::stoull(viol_str); } catch (...) {}
        }
        std::ifstream ima_ifs("/sys/kernel/security/ima/ascii_runtime_measurements");
        if (ima_ifs) {
            std::ostringstream acc;
            std::string line;
            while (std::getline(ima_ifs, line) && ima_entries < 4096) {
                if (!line.empty()) {
                    ++ima_entries;
                    if (ima_entries <= 64) acc << line << "\n";
                }
            }
            const std::string cnt_str = read_trimmed_file("/sys/kernel/security/ima/runtime_measurements_count");
            if (!cnt_str.empty()) {
                try { ima_entries = std::max<uint64_t>(ima_entries, std::stoull(cnt_str)); } catch (...) {}
            }
            const std::string raw_acc = acc.str();
            ima_digest = CryptoUtils::sha256_hex(raw_acc.data(), raw_acc.size());
        } else {
            const std::string fallback_ima = "ima-kernel:" + kernel_ver + ":" + machine_uuid;
            ima_digest = CryptoUtils::sha256_hex(fallback_ima.data(), fallback_ima.size());
        }
    }

    const std::string cmdline = read_trimmed_file("/proc/cmdline");
    const std::string pcr0 = read_pcr_sysfs_or_sealed(0, sys_vendor, kernel_ver);
    const std::string pcr2 = read_pcr_sysfs_or_sealed(2, machine_uuid, cmdline);
    const std::string pcr10 = read_pcr_sysfs_or_sealed(10, ima_digest, std::to_string(ima_entries));

    const std::string pub_hash = CryptoUtils::sha256_hex(
        node_attestation_kp.public_key_pem.data(), node_attestation_kp.public_key_pem.size());
    const uint64_t ts_ns = now_ns_att();
    const std::string canon = canonical_quote_string(
        node_id, att_mode, kernel_ver, machine_uuid, pcr0, pcr2, pcr10,
        ima_digest, ima_entries, ima_violations, ts_ns);
    const auto sig = CryptoUtils::ed25519_sign(
        canon.data(), canon.size(), node_attestation_kp.private_key_pem);

    nlohmann::json quote = {
        {"schema", "sentinel_tpm_ima_v1"},
        {"node_id", node_id},
        {"attestation_mode", att_mode},
        {"kernel_version", kernel_ver},
        {"machine_uuid", machine_uuid},
        {"pcr0_sha256", pcr0},
        {"pcr2_sha256", pcr2},
        {"pcr10_sha256", pcr10},
        {"ima_digest_sha256", ima_digest},
        {"ima_entries", ima_entries},
        {"ima_violations", ima_violations},
        {"timestamp_ns", ts_ns},
        {"signer_pub_pem", node_attestation_kp.public_key_pem},
        {"signature_hex", CryptoUtils::to_hex(sig.data(), sig.size())}
    };

    sentinel::nexus::RegistrationRequest req;
    auto* id = req.mutable_identity();
    id->set_type(dev_type);
    id->set_machine_uuid(machine_uuid);
    id->set_tpm_public_hash(pub_hash);
    id->set_hostname(node_id);
    id->set_kernel_version(kernel_ver);
    id->set_primary_backend(sentinel::nexus::BACKEND_INTEL_OPENVINO);
    id->set_nic_interface(nic_interface);

    req.set_site_identifier("sentinel-sovereign-site");
    req.set_software_version("1.0.0");
    req.set_canary_cohort(cohort);
    req.set_tpm_quote_signature(quote.dump());
    return req;
}

AttestationVerifyResult AttestationVerifier::verify_registration_quote(
    const sentinel::nexus::RegistrationRequest& req,
    const std::optional<PinnedAttestationBaseline>& pinned_baseline,
    bool strict_require_attestation) {
    AttestationVerifyResult res;
    const std::string& raw_quote = req.tpm_quote_signature();

    if (raw_quote.empty()) {
        if (strict_require_attestation) {
            res.accepted = false;
            res.revoked = true;
            res.reason = "STRICT_ATTESTATION_QUOTE_MISSING";
            return res;
        }
        res.accepted = true;
        res.attested = false;
        res.attestation_mode = "UNATTESTED_LEGACY";
        res.kernel_version = req.identity().kernel_version();
        res.tpm_public_hash = req.identity().tpm_public_hash();
        res.reason = "Enrolled without quote (strict hardware attestation disabled)";
        return res;
    }

    nlohmann::json q;
    try {
        q = nlohmann::json::parse(raw_quote);
    } catch (...) {
        res.accepted = false;
        res.revoked = true;
        res.reason = "ATTESTATION_MALFORMED_QUOTE";
        return res;
    }

    const std::string q_node = q.value("node_id", std::string(""));
    const std::string q_mode = q.value("attestation_mode", std::string("DMI_IMA_SEAL"));
    const std::string q_kernel = q.value("kernel_version", std::string(""));
    const std::string q_uuid = q.value("machine_uuid", std::string(""));
    const std::string pcr0 = q.value("pcr0_sha256", std::string(""));
    const std::string pcr2 = q.value("pcr2_sha256", std::string(""));
    const std::string pcr10 = q.value("pcr10_sha256", std::string(""));
    const std::string ima_digest = q.value("ima_digest_sha256", std::string(""));
    const uint64_t ima_entries = q.value("ima_entries", 0ULL);
    const uint64_t ima_violations = q.value("ima_violations", 0ULL);
    const uint64_t ts_ns = q.value("timestamp_ns", 0ULL);
    const std::string pub_pem = q.value("signer_pub_pem", std::string(""));
    const std::string sig_hex = q.value("signature_hex", std::string(""));

    if (pub_pem.empty() || sig_hex.empty() || pcr0.size() != 64 || pcr2.size() != 64 || pcr10.size() != 64) {
        res.accepted = false;
        res.revoked = true;
        res.reason = "ATTESTATION_INCOMPLETE_PCR_BANKS";
        return res;
    }

    const std::string computed_pub_hash = CryptoUtils::sha256_hex(pub_pem.data(), pub_pem.size());
    if (!req.identity().tpm_public_hash().empty() && req.identity().tpm_public_hash() != computed_pub_hash) {
        res.accepted = false;
        res.revoked = true;
        res.reason = "ATTESTATION_IDENTITY_HASH_MISMATCH";
        return res;
    }

    std::vector<uint8_t> sig;
    try {
        sig = CryptoUtils::from_hex(sig_hex);
    } catch (...) {
        res.accepted = false;
        res.revoked = true;
        res.reason = "ATTESTATION_SIGNATURE_HEX_INVALID";
        return res;
    }

    const std::string canon = canonical_quote_string(
        q_node, q_mode, q_kernel, q_uuid, pcr0, pcr2, pcr10,
        ima_digest, ima_entries, ima_violations, ts_ns);
    if (!CryptoUtils::ed25519_verify(canon.data(), canon.size(), sig, pub_pem)) {
        res.accepted = false;
        res.revoked = true;
        res.reason = "ATTESTATION_SIGNATURE_INVALID";
        return res;
    }

    if (ima_violations > 0) {
        res.accepted = false;
        res.revoked = true;
        res.reason = "ATTESTATION_IMA_VIOLATIONS_DETECTED";
        return res;
    }

    if (pinned_baseline.has_value()) {
        if (!pinned_baseline->tpm_public_hash.empty() && pinned_baseline->tpm_public_hash != computed_pub_hash) {
            res.accepted = false;
            res.revoked = true;
            res.reason = "ATTESTATION_TPM_KEY_DRIFT_REJECTED";
            return res;
        }
        if (pinned_baseline->pcr0_sha256 != pcr0 ||
            pinned_baseline->pcr2_sha256 != pcr2 ||
            pinned_baseline->pcr10_sha256 != pcr10 ||
            (!pinned_baseline->kernel_version.empty() && pinned_baseline->kernel_version != q_kernel)) {
            res.accepted = false;
            res.revoked = true;
            res.reason = "ATTESTATION_PCR_DRIFT_REJECTED";
            return res;
        }
    }

    res.accepted = true;
    res.attested = true;
    res.revoked = false;
    res.attestation_mode = q_mode;
    res.tpm_public_hash = computed_pub_hash;
    res.kernel_version = q_kernel;
    res.pcr0_sha256 = pcr0;
    res.pcr2_sha256 = pcr2;
    res.pcr10_sha256 = pcr10;
    res.ima_entries = ima_entries;
    res.ima_violations = ima_violations;
    res.reason = "ATTESTATION_PCR_IMA_VERIFIED";
    return res;
}

} // namespace soc_common
