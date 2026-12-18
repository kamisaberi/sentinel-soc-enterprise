#pragma once

#include "fleet.pb.h"
#include "soc_common/crypto_mtls.hpp"

#include <cstdint>
#include <optional>
#include <string>

namespace soc_common {

struct PinnedAttestationBaseline {
    std::string node_id;
    std::string tpm_public_hash;
    std::string kernel_version;
    std::string pcr0_sha256;
    std::string pcr2_sha256;
    std::string pcr10_sha256;
};

struct AttestationVerifyResult {
    bool accepted = false;
    bool attested = false;
    bool revoked = false;
    std::string attestation_mode = "UNATTESTED";
    std::string tpm_public_hash;
    std::string kernel_version;
    std::string pcr0_sha256;
    std::string pcr2_sha256;
    std::string pcr10_sha256;
    uint64_t ima_entries = 0;
    uint64_t ima_violations = 0;
    std::string reason;
};

class AttestationCollector {
public:
    // Collects TPM 2.0 PCR 0/2/10 (or DMI+IMA sealed fallback) and Linux IMA runtime log
    static sentinel::nexus::RegistrationRequest collect_local_evidence(
        const std::string& node_id,
        const std::string& nic_interface,
        const std::string& cohort,
        const CryptoUtils::Ed25519KeyPairPem& node_attestation_kp);
};

class AttestationVerifier {
public:
    static AttestationVerifyResult verify_registration_quote(
        const sentinel::nexus::RegistrationRequest& req,
        const std::optional<PinnedAttestationBaseline>& pinned_baseline,
        bool strict_require_attestation);
};

} // namespace soc_common
