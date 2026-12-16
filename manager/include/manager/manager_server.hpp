#pragma once

#include "manager/canary_ota_controller.hpp"
#include "manager/compliance_audit_engine.hpp"
#include "manager/fleet_registry.hpp"
#include "manager/killchain_correlator.hpp"
#include "manager/trism_copilot_service.hpp"
#include "soc_common/criteria_ast.hpp"
#include "soc_common/slab_envelope.hpp"

#include <grpcpp/grpcpp.h>
#include <atomic>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_set>

namespace sentinel_manager {

struct ManagerConfig {
    std::string grpc_bind_addr = "0.0.0.0:50051";
    std::string https_bind_addr = "0.0.0.0";
    uint16_t https_port = 8443;
    uint32_t licensed_seats = 64;
    std::string global_slab_path = "/tmp/sentinel_manager_global.slab";
    std::string policy_yaml_path = "/home/kami/sentinel-soc-enterprise/manager/configs/automation_policies.yaml";
    std::string trism_model_xml = "/home/kami/sentinel-soc-enterprise/models/ir_registry/trism_guardrail_ov/model.xml";
    std::string web_root_dir = "/home/kami/sentinel-soc-enterprise/ui/web_console";
    std::string forge_python_bin = "/home/kami/sentinel-soc-enterprise/.venv/bin/python3";
    std::string forge_script_path = "/home/kami/sentinel-soc-enterprise/forge_worker/sentinel_forge_worker/endurance_finetuner.py";
    std::string adapted_models_dir = "/home/kami/sentinel-soc-enterprise/models/ir_registry/adapted";
};

class ManagerServer {
public:
    explicit ManagerServer(ManagerConfig cfg);
    ~ManagerServer();

    static ManagerConfig load_config(const std::string& yaml_path);

    void start_async();
    void wait();
    void stop();

    [[nodiscard]] FleetRegistry& fleet() { return *fleet_; }
    [[nodiscard]] KillChainCorrelator& correlator() { return *correlator_; }
    [[nodiscard]] TrismCopilotService& copilot() { return *copilot_; }
    [[nodiscard]] CanaryOtaController& ota() { return *ota_; }
    [[nodiscard]] soc_common::SlabVault& vault() { return *vault_; }
    [[nodiscard]] const ManagerConfig& config() const { return cfg_; }

    // Scans adapted_models_dir for new passing promotion_verdict.json and stages Canary OTA automatically
    void scan_and_stage_passed_models();

private:
    void https_server_loop();
    void automation_watcher_loop();
    std::string handle_http_request(const std::string& method, const std::string& path, const std::string& body);

    ManagerConfig cfg_;
    std::atomic<bool> running_{false};
    std::unique_ptr<soc_common::SlabVault> vault_;
    std::unique_ptr<soc_common::CriteriaEngine> criteria_;
    std::unique_ptr<FleetRegistry> fleet_;
    std::unique_ptr<KillChainCorrelator> correlator_;
    std::unique_ptr<TrismCopilotService> copilot_;
    std::unique_ptr<CanaryOtaController> ota_;

    std::mutex watcher_mu_;
    std::unordered_set<std::string> staged_versions_;
    std::thread watcher_thread_;

    struct GrpcServicesBundle;
    std::unique_ptr<GrpcServicesBundle> grpc_services_;
    std::unique_ptr<grpc::Server> grpc_server_;
    std::thread https_thread_;
    int https_listen_fd_ = -1;
};

} // namespace sentinel_manager
