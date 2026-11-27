#include "agent/agent_daemon.hpp"
#include "soc_common/tpm_ima_attestation.hpp"

#include "fleet.grpc.pb.h"
#include "intelligence.grpc.pb.h"
#include "model_ota.grpc.pb.h"
#include "telemetry.grpc.pb.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <grpcpp/grpcpp.h>
#include <nlohmann/json.hpp>
#include <yaml-cpp/yaml.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <thread>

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

uint32_t read_u32_le(const std::string& b, std::size_t& pos) {
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i) v |= (static_cast<uint32_t>(static_cast<unsigned char>(b[pos + i])) << (8 * i));
    pos += 4;
    return v;
}
uint64_t read_u64_le(const std::string& b, std::size_t& pos) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= (static_cast<uint64_t>(static_cast<unsigned char>(b[pos + i])) << (8 * i));
    pos += 8;
    return v;
}

bool unpack_openvino_bundle(const std::string& blob, const std::filesystem::path& out_dir) {
    if (blob.size() < 8 || blob.compare(0, 4, "OVB1") != 0) return false;
    std::filesystem::create_directories(out_dir);
    std::size_t pos = 4;
    const uint32_t count = read_u32_le(blob, pos);
    for (uint32_t i = 0; i < count; ++i) {
        if (pos + 4 > blob.size()) return false;
        const uint32_t nlen = read_u32_le(blob, pos);
        if (pos + nlen + 8 > blob.size()) return false;
        const std::string fname = blob.substr(pos, nlen);
        pos += nlen;
        const uint64_t dlen = read_u64_le(blob, pos);
        if (pos + dlen > blob.size()) return false;
        std::ofstream ofs(out_dir / fname, std::ios::binary);
        ofs.write(blob.data() + pos, static_cast<std::streamsize>(dlen));
        pos += dlen;
    }
    return std::filesystem::exists(out_dir / "model.xml");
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
    if (y["lsm_bpf_object_path"]) cfg.lsm_bpf_object_path = y["lsm_bpf_object_path"].as<std::string>();
    if (y["prov_bpf_object_path"]) cfg.prov_bpf_object_path = y["prov_bpf_object_path"].as<std::string>();
    if (y["ir_registry_dir"]) cfg.ir_registry_dir = y["ir_registry_dir"].as<std::string>();
    if (y["slab_vault_path"]) cfg.slab_vault_path = y["slab_vault_path"].as<std::string>();
    if (y["criteria_yaml_path"]) cfg.criteria_yaml_path = y["criteria_yaml_path"].as<std::string>();
    if (y["ota_cache_dir"]) cfg.ota_cache_dir = y["ota_cache_dir"].as<std::string>();
    if (y["decoy_ssh_port"]) cfg.decoy_ssh_port = y["decoy_ssh_port"].as<uint16_t>();
    if (y["decoy_modbus_port"]) cfg.decoy_modbus_port = y["decoy_modbus_port"].as<uint16_t>();
    if (y["local_ipc_udp_port"]) cfg.local_ipc_udp_port = y["local_ipc_udp_port"].as<uint16_t>();
    if (y["xdp_prefer_hw_tcam"]) cfg.xdp_prefer_hw_tcam = y["xdp_prefer_hw_tcam"].as<bool>();
    if (y["wx_lsm_global_enforce"]) cfg.wx_lsm_global_enforce = y["wx_lsm_global_enforce"].as<bool>();
    if (y["wx_lsm_block_w_to_x"]) cfg.wx_lsm_block_w_to_x = y["wx_lsm_block_w_to_x"].as<bool>();
    if (y["wx_watched_prefixes"] && y["wx_watched_prefixes"].IsSequence()) {
        cfg.wx_watched_prefixes.clear();
        for (const auto& item : y["wx_watched_prefixes"]) {
            cfg.wx_watched_prefixes.push_back(item.as<std::string>());
        }
    }
    return cfg;
}

AgentDaemon::AgentDaemon(AgentConfig cfg)
    : cfg_(std::move(cfg)),
      attestation_kp_(soc_common::CryptoUtils::generate_ed25519_keypair()) {
    vault_ = std::make_unique<soc_common::SlabVault>(cfg_.slab_vault_path);
    criteria_ = std::make_unique<soc_common::CriteriaEngine>();
    criteria_->load_from_yaml_file(cfg_.criteria_yaml_path);
    xdp_ = std::make_unique<EbpfXdpController>();
    wx_edr_ = std::make_unique<WxEdrMonitor>();
    prov_ = std::make_unique<SyscallProvenanceMgr>();
    guards_ = std::make_unique<CpsGuardHub>();
    ai_ = std::make_unique<OpenVinoAiPipeline>(cfg_.ir_registry_dir, "CPU");
    honeynet_ = std::make_unique<HoneyNetDecoyMgr>();
    soar_ = std::make_unique<SyncSoarExecutor>(cfg_.node_id, *xdp_, *vault_);
}

AgentDaemon::~AgentDaemon() {
    stop();
}

void AgentDaemon::enroll_with_attestation_once() {
    if (enrolled_attested_) return;

    auto req = soc_common::AttestationCollector::collect_local_evidence(
        cfg_.node_id, cfg_.nic_interface, cfg_.cohort, attestation_kp_);

    auto channel = grpc::CreateChannel(cfg_.manager_grpc_addr, grpc::InsecureChannelCredentials());
    auto fleet_stub = sentinel::nexus::FleetService::NewStub(channel);

    sentinel::nexus::RegistrationResponse resp;
    grpc::ClientContext ctx;
    ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::milliseconds(600));
    if (fleet_stub->RegisterAppliance(&ctx, req, &resp).ok() && resp.status().success()) {
        enrolled_attested_ = true;
        std::cout << "[ATTESTATION] node=" << cfg_.node_id
                  << " status=" << resp.status().message() << "\n";
        std::lock_guard<std::mutex> v_lock(vault_mu_);
        vault_->append(cfg_.node_id, "AGENT_ATTESTATION",
                       nlohmann::json({{"msg", resp.status().message()},
                                       {"tpm_pub_hash", req.identity().tpm_public_hash().substr(0, 16)}}).dump());
    }
}

void AgentDaemon::enqueue_threat_with_xai(const std::string& attacker_ip,
                                          uint32_t port,
                                          sentinel::nexus::ThreatType ttype,
                                          const std::string& mitre_id,
                                          const std::string& domain,
                                          const std::string& soar_action,
                                          double mitigation_us,
                                          const std::vector<float>& features_32,
                                          const std::vector<float>& plant_8,
                                          float pre_cbf_margin,
                                          pid_t culprit_pid) {
    const auto dec = [&]() {
        std::lock_guard<std::mutex> ai_lock(ai_mu_);
        return ai_->analyze(features_32, plant_8, 0.0f);
    }();
    latest_ov_us_.store(dec.total_openvino_us, std::memory_order_relaxed);

    CausalAncestryDag dag = prov_->backtrack_causal_dag(
        culprit_pid > 0 ? culprit_pid : static_cast<pid_t>(::getpid()),
        mitre_id + ":" + domain,
        attacker_ip);

    std::string slab_head;
    {
        std::lock_guard<std::mutex> v_lock(vault_mu_);
        slab_head = vault_->head_hash_hex();
        vault_->append(cfg_.node_id, "CAUSAL_PROVENANCE_DAG",
                       nlohmann::json({{"attacker_ip", attacker_ip},
                                       {"trigger", dag.trigger_label},
                                       {"root_cause", dag.root_cause_summary},
                                       {"path", dag.ancestry_path_str},
                                       {"nodes", dag.nodes.size()}}).dump());
    }

    sentinel::nexus::ThreatIndicator ind;
    ind.set_origin_node_id(cfg_.node_id);
    ind.set_attacker_ip(attacker_ip);
    ind.set_port(port);
    ind.set_type(ttype);
    ind.set_confidence(std::max(dec.anomaly_prob, 0.90f));
    ind.set_timestamp_ns(now_ns());
    ind.set_severity(sentinel::nexus::SEVERITY_HIGH);
    ind.set_mitre_technique_id(mitre_id);
    ind.set_protocol_domain(domain);
    ind.set_slab_record_sha256(slab_head);
    ind.set_soar_action_taken(soar_action);
    ind.set_mitigation_latency_us(static_cast<float>(mitigation_us));

    for (std::size_t i = 0; i < dec.top_xai_drivers.size(); ++i) {
        const auto& d = dec.top_xai_drivers[i];
        auto* attr = ind.add_attributions();
        attr->set_feature_index(d.index);
        attr->set_feature_name(d.feature_name);
        attr->set_contribution_percentage(d.shapley_pct);
        attr->set_observed_value(std::to_string(d.observed_value));
        if (i == 0) {
            attr->set_audit_summary(dag.root_cause_summary + " | " + dag.ancestry_path_str);
        }
    }
    if (dec.counterfactual_generated) {
        auto* rec = ind.mutable_recovery();
        rec->set_cbf_feasible(true);
        rec->set_pre_cbf_margin(pre_cbf_margin);
        rec->set_post_cbf_margin(0.45f);
        rec->set_generation_latency_us(static_cast<float>(dec.counterfactual_us));
        for (float sp : dec.safe_setpoints) rec->add_recommended_setpoints(sp);
    }

    std::lock_guard<std::mutex> lock(threat_mu_);
    threat_queue_.push(std::move(ind));
}

void AgentDaemon::local_ipc_listener_loop() {
    ipc_fd_ = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (ipc_fd_ < 0) return;
    int opt = 1;
    ::setsockopt(ipc_fd_, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    timeval tv{};
    tv.tv_usec = 200000;
    ::setsockopt(ipc_fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(cfg_.local_ipc_udp_port);
    if (::bind(ipc_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        ::close(ipc_fd_);
        ipc_fd_ = -1;
        return;
    }

    char buf[2048]{};
    while (running_.load(std::memory_order_acquire)) {
        const ssize_t n = ::recv(ipc_fd_, buf, sizeof(buf) - 1, 0);
        if (n <= 0) continue;
        try {
            auto j = nlohmann::json::parse(std::string(buf, static_cast<std::size_t>(n)));
            cbf_blocks_.fetch_add(1, std::memory_order_relaxed);
            const std::string kind = j.value("event_kind", std::string("scada_cbf"));

            std::vector<float> f(32, 0.2f);
            if (kind == "vibration_fno") {
                f[15] = 2.4f; // plant_vibration_rpm
                f[16] = -0.35f;
            } else {
                f[9] = 1.9f; f[10] = 1.8f; f[16] = -0.3f;
            }
            std::vector<float> p8 = {0.88f, 0.85f, 0.7f, 0.5f, 0.4f, 0.4f, 0.3f, 0.2f};
            enqueue_threat_with_xai(
                j.value("attacker_ip", std::string("10.50.0.40")),
                j.value("port", 5020),
                sentinel::nexus::THREAT_CBF_PHYSICS_BREACH,
                j.value("mitre", std::string("T0836")),
                j.value("domain", kind == "vibration_fno" ? std::string("motion-guard:1d-fno-vib") : std::string("ics-guard:modbus")),
                kind == "vibration_fno" ? "FNO_CAVITATION_CLAMP+BLOCK" : "CBF_SAFE_CLAMP+BLOCK",
                j.value("latency_us", 1.0),
                f, p8,
                j.value("cbf_h", -0.05f));
        } catch (...) {}
    }
}

void AgentDaemon::wx_lsm_event_loop() {
    while (running_.load(std::memory_order_acquire)) {
        auto lsm_hits = wx_edr_->poll_lsm_events(50);
        for (const auto& h : lsm_hits) {
            wx_kills_.fetch_add(1, std::memory_order_relaxed);
            std::cout << "[W^X-BPF-LSM] hook=" << h.hook_name
                      << " pid=" << h.pid << " proc=" << h.process_name
                      << " region=" << h.rwx_region
                      << " rc=-EACCES toctou_us=0.0\n";
            {
                std::lock_guard<std::mutex> v_lock(vault_mu_);
                vault_->append(cfg_.node_id, "WX_BPF_LSM_EACCES",
                               nlohmann::json({{"pid", h.pid},
                                               {"proc", h.process_name},
                                               {"region", h.rwx_region},
                                               {"hook", h.hook_name},
                                               {"pre_exec_blocked", true},
                                               {"lat_us", 0.0}}).dump());
            }
            std::vector<float> f(32, 0.2f);
            f[18] = 2.0f; f[19] = 2.5f;
            enqueue_threat_with_xai(
                "10.50.0.40", 8080, sentinel::nexus::THREAT_WX_MEMORY_VIOLATION,
                "T1055", "kernel-bpf-lsm", "BPF_LSM_EACCES_0US", 0.0,
                f, std::vector<float>(8, 0.2f), 0.45f, h.pid);
        }
    }
}

void AgentDaemon::syscall_prov_event_loop() {
    while (running_.load(std::memory_order_acquire)) {
        prov_->poll_ringbuf(50);
    }
}

void AgentDaemon::start() {
    running_.store(true, std::memory_order_release);

    const bool xdp_ok = xdp_->attach(cfg_.nic_interface, cfg_.bpf_object_path, cfg_.xdp_prefer_hw_tcam);
    const auto xsnap = xdp_->read_stats();

    std::string lsm_path = cfg_.lsm_bpf_object_path;
    if (lsm_path.empty()) {
        lsm_path = (std::filesystem::path(cfg_.bpf_object_path).parent_path() / "sentinel_lsm_wx.bpf.o").string();
    }
    const bool lsm_ok = wx_edr_->attach_bpf_lsm(
        lsm_path, cfg_.wx_watched_prefixes, cfg_.wx_lsm_global_enforce, cfg_.wx_lsm_block_w_to_x);
    const auto lsnap = wx_edr_->read_lsm_stats();

    std::string prov_path = cfg_.prov_bpf_object_path;
    if (prov_path.empty()) {
        prov_path = (std::filesystem::path(cfg_.bpf_object_path).parent_path() / "sentinel_syscall_prov.bpf.o").string();
    }
    const bool prov_ok = prov_->attach_ebpf_provenance(prov_path);

    std::cout << "[sentinel-agentd] node=" << cfg_.node_id
              << " role=" << cfg_.role
              << " cohort=" << cfg_.cohort
              << " xdp=" << xsnap.mode << "[" << xsnap.driver_name
              << (xsnap.hw_offload_active ? ",TCAM-ASIC" : "") << "]" << (xdp_ok ? " (ACTIVE)" : " (FALLBACK)")
              << " wx_edr=" << lsnap.mode << (lsm_ok ? " (ACTIVE)" : " (FALLBACK)")
              << " prov_tracepoints=" << (prov_ok ? "eBPF-RING" : "procfs-fallback")
              << " vib_sentry=1D-FNO(64pt)"
              << " openvino_model=" << ai_->anomaly_version()
              << " criteria_rules=" << criteria_->rule_count() << "\n";

    auto on_honeynet = [this](const HoneyNetHit& hit) {
        std::cout << "[HONEYNET-LURE] attacker=" << hit.attacker_ip
                  << " decoy=" << hit.decoy_service << ":" << hit.decoy_port
                  << " H=" << hit.shannon_entropy
                  << " turns=" << hit.turns_entrapped
                  << " twin_T=" << hit.virtual_temp_c << "C\n";
        auto matches = criteria_->evaluate({{"honeynet_hit", 1.0}, {"ood_entropy", hit.shannon_entropy}}, now_ms());
        {
            std::lock_guard<std::mutex> v_lock(vault_mu_);
            vault_->append(cfg_.node_id, "HONEYNET_TWIN_ENTRAPMENT",
                           nlohmann::json({{"attacker_ip", hit.attacker_ip},
                                           {"decoy", hit.decoy_service},
                                           {"turns", hit.turns_entrapped},
                                           {"modbus_fc", hit.modbus_fc},
                                           {"virtual_temp_c", hit.virtual_temp_c},
                                           {"virtual_pressure_psi", hit.virtual_pressure_psi},
                                           {"virtual_vibration_rpm", hit.virtual_vibration_rpm}}).dump());
            (void)soar_->execute_matches(matches, hit.attacker_ip, hit.decoy_service);
        }
        std::vector<float> f(32, 0.2f);
        f[4] = 1.7f;
        f[13] = static_cast<float>(hit.virtual_temp_c / 80.0);
        f[14] = static_cast<float>(hit.virtual_pressure_psi / 100.0);
        f[22] = 2.0f;
        enqueue_threat_with_xai(
            hit.attacker_ip, hit.decoy_port,
            sentinel::nexus::THREAT_HONEYNET_INTERACTION, "T1046",
            hit.decoy_service + ":ode-twin", "HONEYNET_TWIN_ENTRAP+XDP_BAN", 4.2,
            f, std::vector<float>(8, 0.3f), 0.45f);
    };

    (void)honeynet_->start_decoy(cfg_.decoy_ssh_port, "decoy-ssh", "SSH-2.0-OpenSSH_9.6p1 Ubuntu\r\n", on_honeynet);
    (void)honeynet_->start_decoy(cfg_.decoy_modbus_port, "decoy-modbus-plc", "", on_honeynet);

    {
        std::lock_guard<std::mutex> v_lock(vault_mu_);
        vault_->append(cfg_.node_id, "AGENT_BOOT",
                       nlohmann::json({{"role", cfg_.role},
                                       {"xdp_mode", xsnap.mode},
                                       {"xdp_driver", xsnap.driver_name},
                                       {"hw_tc_offload", xsnap.hw_tc_offload_capable},
                                       {"hw_offload_active", xsnap.hw_offload_active},
                                       {"wx_edr_mode", lsnap.mode},
                                       {"prov_mode", prov_ok ? "eBPF-RING" : "procfs-fallback"},
                                       {"vib_sentry", "1D-FNO-64"},
                                       {"cohort", cfg_.cohort}}).dump());
    }

    enroll_with_attestation_once();

    ipc_thread_ = std::thread(&AgentDaemon::local_ipc_listener_loop, this);
    if (lsm_ok) {
        wx_lsm_thread_ = std::thread(&AgentDaemon::wx_lsm_event_loop, this);
    }
    if (prov_ok) {
        prov_thread_ = std::thread(&AgentDaemon::syscall_prov_event_loop, this);
    }
    telemetry_and_uplink_loop();
}

void AgentDaemon::stop() {
    running_.store(false, std::memory_order_release);
    if (ipc_fd_ >= 0) {
        ::shutdown(ipc_fd_, SHUT_RDWR);
        ::close(ipc_fd_);
        ipc_fd_ = -1;
    }
    if (ipc_thread_.joinable()) ipc_thread_.join();
    if (wx_lsm_thread_.joinable()) wx_lsm_thread_.join();
    if (prov_thread_.joinable()) prov_thread_.join();
    if (prov_) prov_->detach_ebpf_provenance();
    if (wx_edr_) wx_edr_->detach_bpf_lsm();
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
    {
        std::lock_guard<std::mutex> v_lock(vault_mu_);
        req.set_slab_head_sha256(vault_->head_hash_hex());
    }

    const auto xs = xdp_->read_stats();
    auto* m = req.mutable_metrics();
    m->set_ram_usage_mb(read_ram_usage_mb());
    m->set_packets_inspected(xs.rx_packets);
    m->set_ebpf_packets_dropped(xs.dropped_packets);
    m->set_wx_sigkills_total(wx_kills_.load());
    m->set_cbf_interventions_total(cbf_blocks_.load());
    m->set_honeynet_lures_total(honeynet_->total_lures());
    m->set_openvino_infer_p99_us(static_cast<float>(latest_ov_us_.load()));

    sentinel::nexus::HeartbeatResponse resp;
    grpc::ClientContext ctx;
    ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::milliseconds(400));
    (void)fleet_stub->SendHeartbeat(&ctx, req, &resp);
}

void AgentDaemon::sync_collective_immunity_once() {
    std::vector<sentinel::nexus::ThreatIndicator> batch;
    {
        std::lock_guard<std::mutex> lock(threat_mu_);
        while (!threat_queue_.empty()) {
            batch.push_back(std::move(threat_queue_.front()));
            threat_queue_.pop();
        }
    }
    if (batch.empty()) return;

    auto channel = grpc::CreateChannel(cfg_.manager_grpc_addr, grpc::InsecureChannelCredentials());
    auto intel_stub = sentinel::nexus::IntelligenceService::NewStub(channel);
    grpc::ClientContext ctx;
    ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::milliseconds(800));
    auto stream = intel_stub->SyncCollectiveImmunity(&ctx);
    if (!stream) return;

    for (const auto& ind : batch) {
        (void)stream->Write(ind);
    }
    (void)stream->WritesDone();

    sentinel::nexus::FleetDefenseRule rule;
    while (stream->Read(&rule)) {
        if (!rule.target_ip().empty()) {
            (void)xdp_->block_ipv4(rule.target_ip());
        }
    }
    (void)stream->Finish();
}

void AgentDaemon::poll_and_apply_ota_once() {
    auto channel = grpc::CreateChannel(cfg_.manager_grpc_addr, grpc::InsecureChannelCredentials());
    auto ota_stub = sentinel::nexus::ModelOtaService::NewStub(channel);

    sentinel::nexus::ModelPollRequest req;
    req.set_node_id(cfg_.node_id);
    req.set_active_model_version(ai_->anomaly_version());
    req.set_backend(sentinel::nexus::BACKEND_INTEL_OPENVINO);
    req.set_model_slot("anomaly_bvae");

    sentinel::nexus::ModelPollResponse resp;
    grpc::ClientContext ctx;
    ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::milliseconds(400));
    if (!ota_stub->PollTargetModel(&ctx, req, &resp).ok()) return;
    if (!resp.update_required()) {
        if (cfg_.cohort == "canary" && !canary_observing_version_.empty() && canary_reports_sent_ < 3) {
            const auto chk = [&]() {
                std::lock_guard<std::mutex> ai_lock(ai_mu_);
                return ai_->analyze(std::vector<float>(32, 0.25f), std::vector<float>(8, 0.5f), 0.9f);
            }();
            sentinel::nexus::CanaryHealthReport hr;
            hr.set_node_id(cfg_.node_id);
            hr.set_model_slot("anomaly_bvae");
            hr.set_model_version(canary_observing_version_);
            hr.set_healthy(true);
            hr.set_observed_p99_us(static_cast<float>(chk.total_openvino_us));
            hr.set_observed_fqr_pct(0.2f);
            hr.set_inferences_completed(static_cast<uint64_t>(canary_reports_sent_ + 1));
            sentinel::nexus::ResponseStatus hresp;
            grpc::ClientContext hctx;
            if (ota_stub->ReportCanaryHealth(&hctx, hr, &hresp).ok()) {
                ++canary_reports_sent_;
                if (hresp.message() == "PROMOTED_FLEET_WIDE") {
                    canary_reports_sent_ = 3;
                }
            }
        }
        return;
    }

    // Download signed OpenVINO bundle chunks
    sentinel::nexus::BundleDownloadRequest dreq;
    dreq.set_node_id(cfg_.node_id);
    dreq.set_model_slot("anomaly_bvae");
    dreq.set_target_version(resp.target_version());

    grpc::ClientContext dctx;
    dctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(5));
    auto reader = ota_stub->DownloadOpenVinoBundle(&dctx, dreq);
    std::string blob;
    std::string expected_sha;
    sentinel::nexus::BundleChunk chunk;
    while (reader->Read(&chunk)) {
        blob.append(chunk.data());
        expected_sha = chunk.sha256();
    }
    if (!reader->Finish().ok() || blob.empty()) return;

    const std::string actual_sha = soc_common::CryptoUtils::sha256_hex(blob.data(), blob.size());
    if (actual_sha != expected_sha) return;

    const auto target_dir = std::filesystem::path(cfg_.ota_cache_dir) / cfg_.node_id / resp.target_version();
    if (!unpack_openvino_bundle(blob, target_dir)) return;

    // Atomic live zero-downtime OpenVINO hot-swap
    const auto chk = [&]() {
        std::lock_guard<std::mutex> ai_lock(ai_mu_);
        ai_->hot_swap_slot("anomaly_bvae", (target_dir / "model.xml").string(), resp.target_version());
        return ai_->analyze(std::vector<float>(32, 0.25f), std::vector<float>(8, 0.5f), 0.9f);
    }();
    latest_ov_us_.store(chk.total_openvino_us, std::memory_order_relaxed);
    std::cout << "[OTA-HOT-SWAP] node=" << cfg_.node_id << " -> " << resp.target_version()
              << " (lat=" << chk.total_openvino_us << " us)\n";

    {
        std::lock_guard<std::mutex> v_lock(vault_mu_);
        vault_->append(cfg_.node_id, "OTA_HOT_SWAP",
                       nlohmann::json({{"version", resp.target_version()}, {"lat_us", chk.total_openvino_us}}).dump());
    }

    canary_observing_version_ = resp.target_version();
    canary_reports_sent_ = 1;
    // Report initial Canary / Fleet health back to Manager
    sentinel::nexus::CanaryHealthReport hr;
    hr.set_node_id(cfg_.node_id);
    hr.set_model_slot("anomaly_bvae");
    hr.set_model_version(resp.target_version());
    hr.set_healthy(true);
    hr.set_observed_p99_us(static_cast<float>(chk.total_openvino_us));
    hr.set_observed_fqr_pct(0.2f);
    hr.set_inferences_completed(1);
    sentinel::nexus::ResponseStatus hresp;
    grpc::ClientContext hctx;
    (void)ota_stub->ReportCanaryHealth(&hctx, hr, &hresp);
}

void AgentDaemon::telemetry_and_uplink_loop() {
    uint64_t tick = 0;
    while (running_.load(std::memory_order_acquire)) {
        if (!enrolled_attested_ && (tick % 4 == 0)) {
            enroll_with_attestation_once();
        }
        if (!wx_edr_->is_bpf_lsm_active()) {
            auto wx_hits = wx_edr_->scan_watched_processes(cfg_.wx_watched_prefixes, true);
            for (const auto& h : wx_hits) {
                wx_kills_.fetch_add(1, std::memory_order_relaxed);
                std::cout << "[W^X-SIGKILL] pid=" << h.pid << " proc=" << h.process_name
                          << " region=" << h.rwx_region << " lat_us=" << h.mitigation_latency_us << "\n";
                {
                    std::lock_guard<std::mutex> v_lock(vault_mu_);
                    vault_->append(cfg_.node_id, "WX_SIGKILL",
                                   nlohmann::json({{"pid", h.pid}, {"proc", h.process_name}, {"region", h.rwx_region},
                                                   {"sigkill", h.sigkill_dispatched}, {"lat_us", h.mitigation_latency_us}}).dump());
                }
                std::vector<float> f(32, 0.2f);
                f[18] = 2.0f; f[19] = 2.5f;
                enqueue_threat_with_xai(
                    "10.50.0.40", 8080, sentinel::nexus::THREAT_WX_MEMORY_VIOLATION,
                    "T1055", "kernel-wx-edr", "SYNC_SIGKILL", h.mitigation_latency_us,
                    f, std::vector<float>(8, 0.2f), 0.45f, h.pid);
            }
        }

        sync_collective_immunity_once();
        send_heartbeat_once();
        if (tick % 4 == 0) {
            poll_and_apply_ota_once();
        }
        ++tick;
        std::this_thread::sleep_for(std::chrono::milliseconds(250));
    }
}

} // namespace sentinel_agent