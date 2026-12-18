#pragma once

#include "agent/cps_guard_hub.hpp"
#include "agent/ebpf_xdp_controller.hpp"
#include "agent/honeynet_decoy_mgr.hpp"
#include "agent/openvino_ai_pipeline.hpp"
#include "agent/sync_soar_executor.hpp"
#include "agent/syscall_provenance_mgr.hpp"
#include "agent/wx_edr_monitor.hpp"
#include "intelligence.pb.h"
#include "soc_common/criteria_ast.hpp"
#include "soc_common/crypto_mtls.hpp"
#include "soc_common/slab_envelope.hpp"

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <queue>
#include <string>
#include <thread>
#include <vector>

namespace sentinel_agent {

struct AgentConfig {
    std::string node_id = "vm2-client-it";
    std::string role = "it-kernel-server";
    std::string cohort = "canary";
    std::string manager_grpc_addr = "10.50.0.10:50051";
    std::string nic_interface = "ens33";
    std::string bpf_object_path = "/home/kami/sentinel-soc-enterprise/build/client/sentinel_xdp_guard.bpf.o";
    std::string lsm_bpf_object_path;
    std::string prov_bpf_object_path;
    std::string ir_registry_dir = "/home/kami/sentinel-soc-enterprise/models/ir_registry";
    std::string slab_vault_path = "/tmp/sentinel_agent_spool.slab";
    std::string criteria_yaml_path = "/home/kami/sentinel-soc-enterprise/client/configs/local_criteria_defaults.yaml";
    std::string ota_cache_dir = "/tmp/sentinel_ota_cache";
    uint16_t decoy_ssh_port = 2222;
    uint16_t decoy_modbus_port = 5029;
    uint16_t local_ipc_udp_port = 9105;
    std::vector<std::string> wx_watched_prefixes = {"sentinel-vm2-it", "wx_payload"};
    bool xdp_prefer_hw_tcam = true;
    bool wx_lsm_global_enforce = false;
    bool wx_lsm_block_w_to_x = false;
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
    void local_ipc_listener_loop();
    void wx_lsm_event_loop();
    void syscall_prov_event_loop();
    void enroll_with_attestation_once();
    void send_heartbeat_once();
    void sync_collective_immunity_once();
    void poll_and_apply_ota_once();
    void enqueue_threat_with_xai(const std::string& attacker_ip,
                                 uint32_t port,
                                 sentinel::nexus::ThreatType ttype,
                                 const std::string& mitre_id,
                                 const std::string& domain,
                                 const std::string& soar_action,
                                 double mitigation_us,
                                 const std::vector<float>& features_32,
                                 const std::vector<float>& plant_8,
                                 float pre_cbf_margin,
                                 pid_t culprit_pid = 0);

    AgentConfig cfg_;
    std::atomic<bool> running_{false};
    std::unique_ptr<soc_common::SlabVault> vault_;
    std::unique_ptr<soc_common::CriteriaEngine> criteria_;
    std::unique_ptr<EbpfXdpController> xdp_;
    std::unique_ptr<WxEdrMonitor> wx_edr_;
    std::unique_ptr<SyscallProvenanceMgr> prov_;
    std::unique_ptr<CpsGuardHub> guards_;
    std::unique_ptr<OpenVinoAiPipeline> ai_;
    std::unique_ptr<HoneyNetDecoyMgr> honeynet_;
    std::unique_ptr<SyncSoarExecutor> soar_;

    soc_common::CryptoUtils::Ed25519KeyPairPem attestation_kp_;
    bool enrolled_attested_ = false;

    std::mutex ai_mu_;
    std::mutex vault_mu_;
    std::mutex threat_mu_;
    std::queue<sentinel::nexus::ThreatIndicator> threat_queue_;
    std::thread ipc_thread_;
    std::thread wx_lsm_thread_;
    std::thread prov_thread_;
    int ipc_fd_ = -1;

    std::atomic<uint64_t> wx_kills_{0};
    std::atomic<uint64_t> cbf_blocks_{0};
    std::atomic<double> latest_ov_us_{8.0};
    std::string canary_observing_version_;
    int canary_reports_sent_ = 0;
};

} // namespace sentinel_agent
