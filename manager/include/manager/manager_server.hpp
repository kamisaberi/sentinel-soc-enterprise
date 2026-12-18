#pragma once

#include "manager/canary_ota_controller.hpp"
#include "manager/compliance_audit_engine.hpp"
#include "manager/federated_mesh_controller.hpp"
#include "manager/fleet_pki_authority.hpp"
#include "manager/fleet_registry.hpp"
#include "manager/killchain_correlator.hpp"
#include "manager/rbac_auth_service.hpp"
#include "manager/trism_copilot_service.hpp"
#include "soc_common/criteria_ast.hpp"
#include "soc_common/slab_envelope.hpp"

#include <grpcpp/grpcpp.h>
#include <atomic>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_set>

namespace sentinel_manager {

struct SoarReceiptRecord {
    std::string receipt_id;
    std::string rule_id;
    std::string node_id;
    std::string action_type;
    std::string target;
    bool succeeded = true;
    double latency_us = 0.0;
    uint64_t timestamp_ns = 0;
};

struct ManagerConfig {
    std::string grpc_bind_addr = "0.0.0.0:50051";
    std::string https_bind_addr = "0.0.0.0";
    uint16_t https_port = 8443;
    uint32_t licensed_seats = 64;
    bool mtls_enabled = false;
    bool require_auth = false;
    bool require_hardware_attestation = false;
    std::string certs_dir = "/tmp/sentinel_soc_certs";
    std::string server_san_ip = "10.50.0.10";
    std::string global_slab_path = "/tmp/sentinel_manager_global.slab";
    std::string policy_yaml_path = "/home/kami/sentinel-soc-enterprise/manager/configs/automation_policies.yaml";
    std::string trism_model_xml = "/home/kami/sentinel-soc-enterprise/models/ir_registry/trism_guardrail_ov/model.xml";
    std::string web_root_dir = "/home/kami/sentinel-soc-enterprise/ui/web_console";
    std::string forge_python_bin = "/home/kami/sentinel-soc-enterprise/.venv/bin/python3";
    std::string forge_script_path = "/home/kami/sentinel-soc-enterprise/forge_worker/sentinel_forge_worker/endurance_finetuner.py";
    std::string adapted_models_dir = "/home/kami/sentinel-soc-enterprise/models/ir_registry/adapted";
    std::string copilot_python_bin;
    std::string copilot_bridge_script;
    std::string copilot_slm_dir;
    std::string copilot_unix_sock;

    // Feature 4.2: Hierarchical Federated Mesh Configuration
    std::string site_id = "regional-hq-vm1";
    std::string federation_role = "parent";
    std::string federation_parent_addr;
    std::string federation_wg_iface = "wg-sentinel0";
    uint32_t federation_sync_interval_ms = 1500;
};

class ManagerServer {
public:
    explicit ManagerServer(ManagerConfig cfg);
    ~ManagerServer();

    static ManagerConfig load_config(const std::string& yaml_path);

    void start_async();
    void wait();
    void stop();

    [[nodiscard]] FleetPkiAuthority& pki() { return *pki_; }
    [[nodiscard]] RbacAuthService& rbac() { return *rbac_; }
    [[nodiscard]] FleetRegistry& fleet() { return *fleet_; }
    [[nodiscard]] FederatedMeshController& mesh() { return *mesh_; }
    [[nodiscard]] KillChainCorrelator& correlator() { return *correlator_; }
    [[nodiscard]] TrismCopilotService& copilot() { return *copilot_; }
    [[nodiscard]] CanaryOtaController& ota() { return *ota_; }
    [[nodiscard]] soc_common::SlabVault& vault() { return *vault_; }
    [[nodiscard]] const ManagerConfig& config() const { return cfg_; }

    void scan_and_stage_passed_models();
    bool upsert_policy_yaml(const std::string& yaml_text, const std::string& author, std::string& out_error);
    [[nodiscard]] std::string current_policy_yaml() const;
    void record_soar_receipt(SoarReceiptRecord rec);
    [[nodiscard]] std::string build_live_copilot_context(const std::string& incident_id_filter = "") const;
    bool sync_federation_once();

private:
    void https_server_loop();
    void automation_watcher_loop();
    void federation_sync_loop();
    std::string handle_http_request(const std::string& method,
                                    const std::string& path,
                                    const std::string& body,
                                    const std::string& auth_header,
                                    int& out_status);

    ManagerConfig cfg_;
    std::atomic<bool> running_{false};
    std::unique_ptr<soc_common::SlabVault> vault_;
    mutable std::mutex policy_mu_;
    std::unique_ptr<soc_common::CriteriaEngine> criteria_;
    std::string policy_yaml_cache_;
    std::unique_ptr<FleetPkiAuthority> pki_;
    std::unique_ptr<RbacAuthService> rbac_;
    std::unique_ptr<FleetRegistry> fleet_;
    std::unique_ptr<FederatedMeshController> mesh_;
    std::unique_ptr<KillChainCorrelator> correlator_;
    std::unique_ptr<TrismCopilotService> copilot_;
    std::unique_ptr<CanaryOtaController> ota_;

    mutable std::mutex soar_mu_;
    std::deque<SoarReceiptRecord> soar_receipts_;
    std::atomic<uint64_t> soar_seq_{0};

    std::mutex watcher_mu_;
    std::unordered_set<std::string> staged_versions_;
    std::thread watcher_thread_;
    std::thread federation_thread_;
    uint64_t last_fed_push_ns_ = 0;

    struct GrpcServicesBundle;
    std::unique_ptr<GrpcServicesBundle> grpc_services_;
    std::unique_ptr<grpc::Server> grpc_server_;
    std::thread https_thread_;
    int https_listen_fd_ = -1;
};

} // namespace sentinel_manager
