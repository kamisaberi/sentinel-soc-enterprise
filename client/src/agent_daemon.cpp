#include "agent/agent_daemon.hpp"

#include "fleet.grpc.pb.h"
#include "intelligence.grpc.pb.h"
#include "model_ota.grpc.pb.h"
#include "telemetry.grpc.pb.h"

#include <grpcpp/grpcpp.h>
#include <nlohmann/json.hpp>
#include <yaml-cpp/yaml.h>

#include <chrono>
#include <fstream>
#include <iostream>
#include <thread>
#include <unistd.h>

namespace sentinel_agent {

namespace {
uint64_t now_ns() {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());
}
uint64_t now_ms() { return now_ns() / 1000000ULL; }

float read_ram_usage_mb() {
    std::ifstream ifs("/proc/self/status");
    std::string line;
    while (std::getline(ifs, line)) {
        if (line.rfind("VmRSS:", 0) == 0) {
            std::istringstream iss(line.substr(6));
            float kb = 0.0f;
            iss >> kb;
            return kb / 1024.0f;
        }
    }
    return 0.0f;
}
} // namespace

AgentConfig AgentDaemon::load_config(const std::string& yaml_path) {
    YAML::Node y = YAML::LoadFile(yaml_path);
    AgentConfig cfg;
    if (y["node_id"]) cfg.node_id = y["node_id"].as<std::string>();
    if (y["role"]) cfg.role = y["role"].as<std::string>();
    if (y["cohort"]) cfg.cohort = y["cohort"].as<std::string>();
    if (y["manager_grpc_addr"]) cfg.manager_grpc_addr = y["manager_grpc_addr"].as<std::string>();
    if (y["nic_interface"]) cfg.nic_interface = y["nic_interface"].as<std::string>();
    if (y["bpf_object_path"]) cfg.bpf_object_path = y["bpf_object_path"].as<std::string>();
    if (y["ir_registry_dir"]) cfg.ir_registry_dir = y["ir_registry_dir"].as<std::string>();
    if (y["slab_vault_path"]) cfg.slab_vault_path = y["slab_vault_path"].as<std::string>();
    if (y["criteria_yaml_path"]) cfg.criteria_yaml_path = y["criteria_yaml_path"].as<std::string>();
    if (y["decoy_ssh_port"]) cfg.decoy_ssh_port = y["decoy_ssh_port"].as<uint16_t>();
    if (y["decoy_modbus_port"]) cfg.decoy_modbus_port = y["decoy_modbus_port"].as<uint16_t>();
    return cfg;
}

AgentDaemon::AgentDaemon(AgentConfig cfg) : cfg_(std::move(cfg)) {
    vault_ = std::make_unique<soc_common::SlabVault>(cfg_.slab_vault_path);
    criteria_ = std::make_unique<soc_common::CriteriaEngine>();
    criteria_->load_from_yaml_file(cfg_.criteria_yaml_path);
    xdp_ = std::make_unique<EbpfXdpController>();
    wx_edr_ = std::make_unique<WxEdrMonitor>();
    guards_ = std::make_unique<CpsGuardHub>();
    ai_ = std::make_unique<OpenVinoAiPipeline>(cfg_.ir_registry_dir, "CPU");
    honeynet_ = std::make_unique<HoneyNetDecoyMgr>();
    soar_ = std::make_unique<SyncSoarExecutor>(cfg_.node_id, *xdp_, *vault_);
}

AgentDaemon::~AgentDaemon() {
    stop();
}

void AgentDaemon::start() {
    running_.store(true, std::memory_order_release);

    const bool xdp_ok = xdp_->attach(cfg_.nic_interface, cfg_.bpf_object_path);
    const auto xsnap = xdp_->read_stats();
    std::cout << "[sentinel-agentd] node=" << cfg_.node_id
              << " role=" << cfg_.role
              << " cohort=" << cfg_.cohort
              << " xdp=" << xsnap.mode << (xdp_ok ? " (ACTIVE)" : " (FALLBACK)")
              << " openvino_model=" << ai_->anomaly_version()
              << " criteria_rules=" << criteria_->rule_count() << "\n";

    auto on_honeynet = [this](const HoneyNetHit& hit) {
        std::cout << "[HONEYNET-LURE] attacker=" << hit.attacker_ip
                  << " decoy=" << hit.decoy_service << ":" << hit.decoy_port
                  << " H=" << hit.shannon_entropy << "\n";
        auto matches = criteria_->evaluate({{"honeynet_hit", 1.0}, {"ood_entropy", hit.shannon_entropy}}, now_ms());
        (void)soar_->execute_matches(matches, hit.attacker_ip, hit.decoy_service);
    };

    (void)honeynet_->start_decoy(cfg_.decoy_ssh_port, "decoy-ssh", "SSH-2.0-OpenSSH_9.6p1 Ubuntu\r\n", on_honeynet);
    (void)honeynet_->start_decoy(cfg_.decoy_modbus_port, "decoy-modbus-plc", "", on_honeynet);

    vault_->append(cfg_.node_id, "AGENT_BOOT",
                   nlohmann::json({{"role", cfg_.role}, {"xdp_mode", xsnap.mode}, {"cohort", cfg_.cohort}}).dump());

    telemetry_and_uplink_loop();
}

void AgentDaemon::stop() {
    running_.store(false, std::memory_order_release);
    if (honeynet_) honeynet_->stop_all();
    if (xdp_) xdp_->detach();
}

void AgentDaemon::send_heartbeat_once() {
    auto channel = grpc::CreateChannel(cfg_.manager_grpc_addr, grpc::InsecureChannelCredentials());
    auto fleet_stub = sentinel::nexus::FleetService::NewStub(channel);

    sentinel::nexus::HeartbeatRequest req;
    req.set_node_id(cfg_.node_id);
    req.set_timestamp_ns(now_ns());
    req.set_active_model_version(ai_->anomaly_version());
    req.set_slab_head_sha256(vault_->head_hash_hex());

    const auto xs = xdp_->read_stats();
    auto* m = req.mutable_metrics();
    m->set_ram_usage_mb(read_ram_usage_mb());
    m->set_packets_inspected(xs.rx_packets);
    m->set_ebpf_packets_dropped(xs.dropped_packets);
    m->set_wx_sigkills_total(wx_kills_.load());
    m->set_cbf_interventions_total(cbf_blocks_.load());
    m->set_honeynet_lures_total(honeynet_->total_lures());

    sentinel::nexus::HeartbeatResponse resp;
    grpc::ClientContext ctx;
    ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::milliseconds(500));
    (void)fleet_stub->SendHeartbeat(&ctx, req, &resp);
}

void AgentDaemon::telemetry_and_uplink_loop() {
    while (running_.load(std::memory_order_acquire)) {
        // 1. Synchronous W^X EDR memory sweep
        auto wx_hits = wx_edr_->scan_watched_processes(cfg_.wx_watched_prefixes, true);
        for (const auto& h : wx_hits) {
            wx_kills_.fetch_add(1, std::memory_order_relaxed);
            std::cout << "[W^X-SIGKILL] pid=" << h.pid << " proc=" << h.process_name
                      << " region=" << h.rwx_region << " lat_us=" << h.mitigation_latency_us << "\n";
            vault_->append(cfg_.node_id, "WX_SIGKILL",
                           nlohmann::json({{"pid", h.pid}, {"proc", h.process_name}, {"region", h.rwx_region},
                                           {"sigkill", h.sigkill_dispatched}, {"lat_us", h.mitigation_latency_us}}).dump());
        }

        // 2. Heartbeat to Manager (non-blocking autonomous survival if offline)
        send_heartbeat_once();

        std::this_thread::sleep_for(std::chrono::milliseconds(250));
    }
}

} // namespace sentinel_agent
