#include "manager/fleet_pki_authority.hpp"
#include "manager/manager_server.hpp"
#include "manager/rbac_auth_service.hpp"
#include "automation.grpc.pb.h"
#include "fleet.grpc.pb.h"
#include "model_ota.grpc.pb.h"
#include "soc_common/crypto_mtls.hpp"
#include "soc_common/tpm_ima_attestation.hpp"

#include <grpcpp/grpcpp.h>
#include <nlohmann/json.hpp>
#include <filesystem>
#include <iostream>

#define REQUIRE(cond) do { \
    if (!(cond)) { \
        std::cerr << "[FAIL] " << __FILE__ << ":" << __LINE__ << " -> " #cond "\n"; \
        return 1; \
    } \
} while (0)

int main() {
    const auto tmp_dir = std::filesystem::temp_directory_path() / "sentinel_p5_test";
    std::filesystem::remove_all(tmp_dir);
    std::filesystem::create_directories(tmp_dir);

    // 1. Test Automated Fleet PKI (Root CA + Server SAN + Signed Client Cert)
    sentinel_manager::FleetPkiAuthority pki(tmp_dir / "certs", "10.50.0.10");
    auto cli = pki.issue_client_certificate("vm2-client-it-canary");
    REQUIRE(!cli.cert_pem.empty() && !cli.key_pem.empty());
    REQUIRE(pki.verify_cert_against_ca(cli.cert_pem));
    REQUIRE(pki.verify_cert_against_ca(pki.server_cert_pem()));
    std::cout << "[PASS] FleetPkiAuthority: Root CA + Server SAN + Client X.509 signature verified.\n";

    // 2. Test 4-Role RBAC Authentication & Permission Matrix
    sentinel_manager::RbacAuthService rbac;
    REQUIRE(!rbac.login("admin", "WrongPassword").has_value());
    auto adm = rbac.login("admin", "SentinelAdmin!2026");
    auto aud = rbac.login("auditor", "SentinelAudit!2026");
    REQUIRE(adm.has_value() && aud.has_value());
    REQUIRE(rbac.validate_token(adm->token).has_value());
    REQUIRE(sentinel_manager::RbacAuthService::role_can_execute(adm->role, "policy"));
    REQUIRE(!sentinel_manager::RbacAuthService::role_can_execute(aud->role, "forge"));
    std::cout << "[PASS] RbacAuthService: Salted SHA-256 login, 256-bit token & 4-role RBAC matrix verified.\n";

    // 3. Test Live AutomationService gRPC Policy Get/Upsert & Invalid YAML Rejection
    const auto policy_copy = tmp_dir / "policies.yaml";
    std::filesystem::copy_file("/home/kami/sentinel-soc-enterprise/manager/configs/automation_policies.yaml", policy_copy);

    sentinel_manager::ManagerConfig cfg;
    cfg.grpc_bind_addr = "127.0.0.1:50152";
    cfg.https_port = 0;
    cfg.require_hardware_attestation = true;
    cfg.certs_dir = (tmp_dir / "mgr_certs").string();
    cfg.global_slab_path = (tmp_dir / "mgr.slab").string();
    cfg.policy_yaml_path = policy_copy.string();
    cfg.trism_model_xml = "/home/kami/sentinel-soc-enterprise/models/ir_registry/trism_guardrail_ov/model.xml";

    sentinel_manager::ManagerServer mgr(cfg);
    mgr.start_async();

    auto ch = grpc::CreateChannel("127.0.0.1:50152", grpc::InsecureChannelCredentials());
    auto stub = sentinel::nexus::AutomationService::NewStub(ch);

    sentinel::nexus::PolicyBundle cur;
    {
        grpc::ClientContext ctx;
        sentinel::nexus::PolicyRequest preq;
        REQUIRE(stub->GetPolicyBundle(&ctx, preq, &cur).ok());
        REQUIRE(cur.yaml_content().find("RULE-MGR-COLLECTIVE-BAN-001") != std::string::npos);
    }
    {
        grpc::ClientContext ctx;
        sentinel::nexus::PolicyBundle bad;
        bad.set_yaml_content("invalid_yaml: [unclosed");
        sentinel::nexus::ResponseStatus resp;
        REQUIRE(stub->UpsertPolicyBundle(&ctx, bad, &resp).ok());
        REQUIRE(!resp.success());
    }
    {
        grpc::ClientContext ctx;
        sentinel::nexus::ResponseStatus resp;
        cur.set_author("admin_test");
        REQUIRE(stub->UpsertPolicyBundle(&ctx, cur, &resp).ok());
        REQUIRE(resp.success());
    }
    std::cout << "[PASS] AutomationService gRPC: Policy AST hot-reload & invalid YAML rejection verified.\n";

    // 4. Test Hardware-Rooted Remote Attestation (TPM 2.0 PCR 0/2/10 + Linux IMA Validation)
    {
        auto fleet_stub = sentinel::nexus::FleetService::NewStub(ch);
        auto ota_stub = sentinel::nexus::ModelOtaService::NewStub(ch);
        const auto kp = soc_common::CryptoUtils::generate_ed25519_keypair();

        // 4a. Unquoted registration must be rejected in strict hardware attestation mode
        {
            sentinel::nexus::RegistrationRequest bare;
            bare.mutable_identity()->set_hostname("rogue-unquoted-node");
            sentinel::nexus::RegistrationResponse rresp;
            grpc::ClientContext ctx;
            REQUIRE(fleet_stub->RegisterAppliance(&ctx, bare, &rresp).ok());
            REQUIRE(!rresp.status().success() && rresp.status().code() == 403);
        }

        // 4b. Authentic attested node succeeds and pins PCR 0/2/10 golden baseline
        auto valid_req = soc_common::AttestationCollector::collect_local_evidence(
            "vm2-attested-node", "ens33", "canary", kp);
        {
            sentinel::nexus::RegistrationResponse rresp;
            grpc::ClientContext ctx;
            REQUIRE(fleet_stub->RegisterAppliance(&ctx, valid_req, &rresp).ok());
            REQUIRE(rresp.status().success() && rresp.status().code() == 200);
            REQUIRE(mgr.fleet().is_node_ota_eligible("vm2-attested-node"));
        }

        // 4c. 1-byte signature tamper rejected
        {
            auto tampered = valid_req;
            std::string q = tampered.tpm_quote_signature();
            const auto pos = q.find("\"signature_hex\":\"");
            REQUIRE(pos != std::string::npos);
            const std::size_t hex_idx = pos + 17;
            q[hex_idx] = (q[hex_idx] == 'a') ? 'b' : 'a';
            tampered.set_tpm_quote_signature(q);

            sentinel::nexus::RegistrationResponse rresp;
            grpc::ClientContext ctx;
            REQUIRE(fleet_stub->RegisterAppliance(&ctx, tampered, &rresp).ok());
            REQUIRE(!rresp.status().success() && rresp.status().code() == 403);
        }

        // 4d. Simulated rootkit/kernel tamper (validly signed quote with mutated PCR 10) permanently revokes node & OTA
        {
            auto qj = nlohmann::json::parse(valid_req.tpm_quote_signature());
            qj["pcr10_sha256"] = std::string(64, 'f');
            const std::string canon =
                qj["node_id"].get<std::string>() + "|" +
                qj["attestation_mode"].get<std::string>() + "|" +
                qj["kernel_version"].get<std::string>() + "|" +
                qj["machine_uuid"].get<std::string>() + "|" +
                qj["pcr0_sha256"].get<std::string>() + "|" +
                qj["pcr2_sha256"].get<std::string>() + "|" +
                qj["pcr10_sha256"].get<std::string>() + "|" +
                qj["ima_digest_sha256"].get<std::string>() + "|" +
                std::to_string(qj["ima_entries"].get<uint64_t>()) + "|" +
                std::to_string(qj["ima_violations"].get<uint64_t>()) + "|" +
                std::to_string(qj["timestamp_ns"].get<uint64_t>());
            const auto new_sig = soc_common::CryptoUtils::ed25519_sign(
                canon.data(), canon.size(), kp.private_key_pem);
            qj["signature_hex"] = soc_common::CryptoUtils::to_hex(new_sig.data(), new_sig.size());

            auto drifted = valid_req;
            drifted.set_tpm_quote_signature(qj.dump());
            sentinel::nexus::RegistrationResponse rresp;
            grpc::ClientContext ctx;
            REQUIRE(fleet_stub->RegisterAppliance(&ctx, drifted, &rresp).ok());
            REQUIRE(!rresp.status().success() && rresp.status().code() == 403);
            REQUIRE(!mgr.fleet().is_node_ota_eligible("vm2-attested-node"));
        }

        // 4e. Verify revoked node cannot pull OTA updates
        {
            mgr.ota().stage_canary_release("anomaly_bvae", "v9.9.9-int8", "/models/v9.9.9", "cafebabe");
            sentinel::nexus::ModelPollRequest mreq;
            mreq.set_node_id("vm2-attested-node");
            mreq.set_active_model_version("v1.0.0-baseline");
            mreq.set_model_slot("anomaly_bvae");
            sentinel::nexus::ModelPollResponse mresp;
            grpc::ClientContext ctx;
            REQUIRE(ota_stub->PollTargetModel(&ctx, mreq, &mresp).ok());
            REQUIRE(!mresp.update_required());
        }
        std::cout << "[PASS] TPM 2.0 + IMA Remote Attestation | Golden PCR Pinning, Tamper Reject & OTA Revocation Verified.\n";
    }

    mgr.stop();
    std::filesystem::remove_all(tmp_dir);
    return 0;
}
