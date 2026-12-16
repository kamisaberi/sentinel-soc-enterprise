#pragma once

#include "agent/cps_guard_hub.hpp"
#include "agent/ebpf_xdp_controller.hpp"
#include "agent/honeynet_decoy_mgr.hpp"
#include "agent/openvino_ai_pipeline.hpp"
#include "agent/sync_soar_executor.hpp"
#include "agent/wx_edr_monitor.hpp"
#include "soc_common/criteria_ast.hpp"
#include "soc_common/slab_envelope.hpp"

#include <atomic>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace sentinel_agent {

struct AgentConfig {
    std::string node_id = "vm2-client-it";
    std::string role = "it-kernel-server"; // or "ot-cps-gateway"
    std::string cohort = "canary";         // or "production"
    std::string manager_grpc_addr = "10.50.0.10:50051";
    std::string nic_interface = "ens33";
    std::string bpf_object_path = "/home/kami/sentinel-soc-enterprise/build/client/sentinel_xdp_guard.bpf.o";
    std::string ir_registry_dir = "/home/kami/sentinel-soc-enterprise/models/ir_registry";
    std::string slab_vault_path = "/var/lib/sentinel-agent/local_spool.slab";
    std::string criteria_yaml_path = "/home/kami/sentinel-soc-enterprise/client/configs/local_criteria_defaults.yaml";
    uint16_t decoy_ssh_port = 2222;
    uint16_t decoy_modbus_port = 5029;
    std::vector<std::string> wx_watched_prefixes = {"sentinel-vm2-it", "wx_payload"};
};

class AgentDaemon {
public:
    explicit AgentDaemon(AgentConfig cfg);
    ~AgentDaemon();

    static AgentConfig load_config(const std::string& yaml_path);
    void start();
    void stop();

private:
    void telemetry_and_uplink_loop();
    void send_heartbeat_once();

    AgentConfig cfg_;
    std::atomic<bool> running_{false};
    std::unique_ptr<soc_common::SlabVault> vault_;
    std::unique_ptr<soc_common::CriteriaEngine> criteria_;
    std::unique_ptr<EbpfXdpController> xdp_;
    std::unique_ptr<WxEdrMonitor> wx_edr_;
    std::unique_ptr<CpsGuardHub> guards_;
    std::unique_ptr<OpenVinoAiPipeline> ai_;
    std::unique_ptr<HoneyNetDecoyMgr> honeynet_;
    std::unique_ptr<SyncSoarExecutor> soar_;
    std::atomic<uint64_t> wx_kills_{0};
    std::atomic<uint64_t> cbf_blocks_{0};
};

} // namespace sentinel_agent
