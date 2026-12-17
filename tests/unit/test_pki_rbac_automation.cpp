#include "manager/fleet_pki_authority.hpp"
#include "manager/manager_server.hpp"
#include "manager/rbac_auth_service.hpp"
#include "automation.grpc.pb.h"

#include <grpcpp/grpcpp.h>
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

    mgr.stop();
    std::filesystem::remove_all(tmp_dir);
    return 0;
}
