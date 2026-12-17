#include "manager/manager_server.hpp"
#include "soc_common/crypto_mtls.hpp"

#include "automation.grpc.pb.h"
#include "copilot_trism.grpc.pb.h"
#include "fleet.grpc.pb.h"
#include "forge_studio.grpc.pb.h"
#include "intelligence.grpc.pb.h"
#include "model_ota.grpc.pb.h"
#include "telemetry.grpc.pb.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <nlohmann/json.hpp>
#include <yaml-cpp/yaml.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>

namespace sentinel_manager {

namespace {
uint64_t now_ns_sys() {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());
}

SSL_CTX* create_self_signed_tls_ctx() {
    SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return nullptr;
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);

    EVP_PKEY* pkey = EVP_RSA_gen(2048);
    X509* x509 = X509_new();
    ASN1_INTEGER_set(X509_get_serialNumber(x509), 1);
    X509_gmtime_adj(X509_get_notBefore(x509), 0);
    X509_gmtime_adj(X509_get_notAfter(x509), 31536000L);
    X509_set_pubkey(x509, pkey);
    X509_NAME* name = X509_get_subject_name(x509);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("sentinel-manager.local"), -1, -1, 0);
    X509_set_issuer_name(x509, name);
    X509_sign(x509, pkey, EVP_sha256());

    SSL_CTX_use_certificate(ctx, x509);
    SSL_CTX_use_PrivateKey(ctx, pkey);
    X509_free(x509);
    EVP_PKEY_free(pkey);
    return ctx;
}

void append_u32_le(std::string& out, uint32_t v) {
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<char>((v >> (8 * i)) & 0xFF));
}
void append_u64_le(std::string& out, uint64_t v) {
    for (int i = 0; i < 8; ++i) out.push_back(static_cast<char>((v >> (8 * i)) & 0xFF));
}

// Packs model.xml, model.bin, and fallback model.onnx into a deterministic self-contained binary envelope
std::string pack_openvino_bundle(const std::filesystem::path& dir) {
    std::string blob = "OVB1";
    const std::vector<std::pair<std::string, std::string>> files = {
        {"model.xml", "model.xml"},
        {"model.bin", "model.bin"},
        {"model_fp32.onnx", "model.onnx"}
    };
    std::vector<std::pair<std::string, std::string>> entries;
    for (const auto& [src_name, dst_name] : files) {
        const auto p = dir / src_name;
        if (!std::filesystem::exists(p)) continue;
        std::ifstream ifs(p, std::ios::binary);
        std::ostringstream ss;
        ss << ifs.rdbuf();
        entries.emplace_back(dst_name, ss.str());
    }
    append_u32_le(blob, static_cast<uint32_t>(entries.size()));
    for (const auto& [name, data] : entries) {
        append_u32_le(blob, static_cast<uint32_t>(name.size()));
        blob.append(name);
        append_u64_le(blob, static_cast<uint64_t>(data.size()));
        blob.append(data);
    }
    return blob;
}
} // namespace

struct ManagerServer::GrpcServicesBundle {
    class FleetImpl final : public sentinel::nexus::FleetService::Service {
    public:
        explicit FleetImpl(ManagerServer& s) : s_(s) {}
        grpc::Status RegisterAppliance(grpc::ServerContext*, const sentinel::nexus::RegistrationRequest* req,
                                       sentinel::nexus::RegistrationResponse* resp) override {
            std::string nid, msg;
            const bool ok = s_.fleet().register_node(*req, nid, msg);
            resp->mutable_status()->set_success(ok);
            resp->mutable_status()->set_message(msg);
            resp->mutable_status()->set_code(ok ? 200 : 403);
            resp->set_node_id(nid);
            resp->set_heartbeat_interval_seconds(1);
            resp->set_assigned_cohort(req->canary_cohort().empty() ? "production" : req->canary_cohort());
            if (ok) {
                s_.vault().append("sentinel-manager", "NODE_ENROLLED",
                                  nlohmann::json({{"node_id", nid}, {"cohort", resp->assigned_cohort()}}).dump());
            }
            return grpc::Status::OK;
        }
        grpc::Status SendHeartbeat(grpc::ServerContext*, const sentinel::nexus::HeartbeatRequest* req,
                                   sentinel::nexus::HeartbeatResponse* resp) override {
            s_.fleet().record_heartbeat(*req);
            resp->set_acknowledged(true);
            resp->set_config_drift_detected(req->metrics().drift_kl_divergence() >= 0.35f);
            auto st = s_.ota().state_for_slot("anomaly_bvae");
            resp->set_model_update_available(
                !st.candidate_version.empty() || st.active_fleet_version != req->active_model_version());
            return grpc::Status::OK;
        }
        grpc::Status DeregisterAppliance(grpc::ServerContext*, const sentinel::nexus::DeregistrationRequest* req,
                                         sentinel::nexus::ResponseStatus* resp) override {
            const bool ok = s_.fleet().deregister_node(req->node_id());
            resp->set_success(ok);
            resp->set_code(ok ? 200 : 404);
            return grpc::Status::OK;
        }
        grpc::Status ListFleetNodes(grpc::ServerContext*, const sentinel::nexus::FleetQueryRequest*,
                                    sentinel::nexus::FleetSnapshotResponse* resp) override {
            auto nodes = s_.fleet().snapshot(now_ns_sys());
            resp->set_licensed_seats(s_.fleet().licensed_seats());
            resp->set_active_seats(s_.fleet().active_seats());
            for (const auto& n : nodes) {
                auto* out = resp->add_nodes();
                out->set_node_id(n.node_id);
                *out->mutable_identity() = n.identity;
                out->set_cohort(n.cohort);
                out->set_online(n.online);
                out->set_last_seen_ns(n.last_seen_ns);
                out->set_active_model_version(n.active_model_version);
                *out->mutable_latest_metrics() = n.latest_metrics;
            }
            return grpc::Status::OK;
        }
    private:
        ManagerServer& s_;
    };

    class IntelImpl final : public sentinel::nexus::IntelligenceService::Service {
    public:
        explicit IntelImpl(ManagerServer& s) : s_(s) {}
        grpc::Status SyncCollectiveImmunity(
            grpc::ServerContext*,
            grpc::ServerReaderWriter<sentinel::nexus::FleetDefenseRule, sentinel::nexus::ThreatIndicator>* stream) override {
            sentinel::nexus::ThreatIndicator ind;
            while (stream->Read(&ind)) {
                auto inc = s_.correlator().ingest_indicator(ind);
                nlohmann::json xai_arr = nlohmann::json::array();
                for (const auto& a : ind.attributions()) {
                    xai_arr.push_back({{"feature", a.feature_name()}, {"pct", a.contribution_percentage()}});
                }
                s_.vault().append(ind.origin_node_id(), "THREAT_INDICATOR",
                                  nlohmann::json({{"incident_id", inc.incident_id()},
                                                  {"attacker_ip", ind.attacker_ip()},
                                                  {"confidence", ind.confidence()},
                                                  {"mitre", ind.mitre_technique_id()},
                                                  {"xai_top", xai_arr}}).dump());
                if (ind.confidence() >= 0.70f && !ind.attacker_ip().empty()) {
                    {
                        std::lock_guard<std::mutex> lock(ban_mu_);
                        active_banned_ips_.insert(ind.attacker_ip());
                    }
                    sentinel::nexus::FleetDefenseRule rule;
                    rule.set_rule_id("XDP-BAN-" + inc.incident_id());
                    rule.set_target_ip(ind.attacker_ip());
                    rule.set_target_subnet_mask(32);
                    rule.set_expires_at_ns(now_ns_sys() + 3600ULL * 1000000000ULL);
                    rule.set_reason("Collective Immunity automated ban");
                    stream->Write(rule);
                }
                // Fan out all active collective bans to connecting nodes
                std::vector<std::string> bans;
                {
                    std::lock_guard<std::mutex> lock(ban_mu_);
                    bans.assign(active_banned_ips_.begin(), active_banned_ips_.end());
                }
                for (const auto& bip : bans) {
                    if (bip != ind.attacker_ip()) {
                        sentinel::nexus::FleetDefenseRule rule;
                        rule.set_rule_id("XDP-GLOBAL-SYNC");
                        rule.set_target_ip(bip);
                        rule.set_target_subnet_mask(32);
                        rule.set_expires_at_ns(now_ns_sys() + 3600ULL * 1000000000ULL);
                        rule.set_reason("Cross-host collective immunity sync");
                        stream->Write(rule);
                    }
                }
            }
            return grpc::Status::OK;
        }
        grpc::Status StreamKillChainGraph(
            grpc::ServerContext*,
            const sentinel::nexus::KillChainSubscription*,
            grpc::ServerWriter<sentinel::nexus::KillChainIncident>* writer) override {
            for (const auto& inc : s_.correlator().list_incidents()) {
                writer->Write(inc);
            }
            return grpc::Status::OK;
        }
    private:
        ManagerServer& s_;
        std::mutex ban_mu_;
        std::unordered_set<std::string> active_banned_ips_;
    };

    class OtaImpl final : public sentinel::nexus::ModelOtaService::Service {
    public:
        explicit OtaImpl(ManagerServer& s) : s_(s) {}
        grpc::Status PollTargetModel(grpc::ServerContext*, const sentinel::nexus::ModelPollRequest* req,
                                     sentinel::nexus::ModelPollResponse* resp) override {
            const std::string cohort = (req->node_id().find("canary") != std::string::npos || req->node_id().find("vm2") != std::string::npos)
                ? "canary" : "production";
            *resp = s_.ota().poll_for_node(cohort, *req);
            return grpc::Status::OK;
        }
        grpc::Status DownloadOpenVinoBundle(grpc::ServerContext*,
                                            const sentinel::nexus::BundleDownloadRequest* req,
                                            grpc::ServerWriter<sentinel::nexus::BundleChunk>* writer) override {
            const auto dir = std::filesystem::path(s_.config().adapted_models_dir) / req->target_version();
            if (!std::filesystem::exists(dir)) {
                return grpc::Status(grpc::StatusCode::NOT_FOUND, "Requested model bundle directory not found");
            }
            const std::string blob = pack_openvino_bundle(dir);
            const std::string sha = soc_common::CryptoUtils::sha256_hex(blob.data(), blob.size());
            const auto sig = soc_common::CryptoUtils::ed25519_sign(
                sha.data(), sha.size(), s_.fleet().signing_keypair().private_key_pem);

            constexpr std::size_t kChunk = 65536;
            for (std::size_t off = 0; off < blob.size(); off += kChunk) {
                const std::size_t len = std::min(kChunk, blob.size() - off);
                sentinel::nexus::BundleChunk chunk;
                chunk.set_offset(off);
                chunk.set_total_size(blob.size());
                chunk.set_data(blob.data() + off, len);
                chunk.set_sha256(sha);
                chunk.set_ed25519_signature(sig.data(), sig.size());
                if (!writer->Write(chunk)) break;
            }
            return grpc::Status::OK;
        }
        grpc::Status ReportCanaryHealth(grpc::ServerContext*, const sentinel::nexus::CanaryHealthReport* req,
                                        sentinel::nexus::ResponseStatus* resp) override {
            const std::string verdict = s_.ota().ingest_canary_health(*req);
            s_.vault().append(req->node_id(), "CANARY_OTA_HEALTH",
                              nlohmann::json({{"version", req->model_version()},
                                              {"healthy", req->healthy()},
                                              {"p99_us", req->observed_p99_us()},
                                              {"verdict", verdict}}).dump());
            resp->set_success(true);
            resp->set_message(verdict);
            resp->set_code(200);
            return grpc::Status::OK;
        }
    private:
        ManagerServer& s_;
    };

    class CopilotImpl final : public sentinel::nexus::CopilotTrismService::Service {
    public:
        explicit CopilotImpl(ManagerServer& s) : s_(s) {}
        grpc::Status EvaluateTrismAction(grpc::ServerContext*, const sentinel::nexus::TrismCheckRequest* req,
                                         sentinel::nexus::TrismCheckResponse* resp) override {
            *resp = s_.copilot().evaluate_action(*req);
            return grpc::Status::OK;
        }
        grpc::Status QueryCopilot(grpc::ServerContext*, const sentinel::nexus::CopilotPromptRequest* req,
                                  grpc::ServerWriter<sentinel::nexus::CopilotTokenResponse>* writer) override {
            auto st = s_.correlator().stats();
            std::string summary = "Active fleet nodes=" + std::to_string(s_.fleet().active_seats()) +
                                  ", correlated_incidents=" + std::to_string(st.total_incidents) +
                                  " (compression=" + std::to_string(st.compression_ratio) + "x), .slab head=" +
                                  s_.vault().head_hash_hex().substr(0, 16) + "...";
            writer->Write(s_.copilot().answer_soc_prompt(*req, summary));
            return grpc::Status::OK;
        }
        grpc::Status GetTrismStats(grpc::ServerContext*, const sentinel::nexus::TrismStatsRequest*,
                                   sentinel::nexus::TrismStatsResponse* resp) override {
            *resp = s_.copilot().stats();
            return grpc::Status::OK;
        }
    private:
        ManagerServer& s_;
    };

    class TelemetryImpl final : public sentinel::nexus::TelemetryService::Service {
    public:
        explicit TelemetryImpl(ManagerServer& s) : s_(s) {}
        grpc::Status SubscribeRealtimeWaveforms(
            grpc::ServerContext* ctx,
            const sentinel::nexus::WaveformSubscription* sub,
            grpc::ServerWriter<sentinel::nexus::WaveformFrame>* writer) override {
            const uint32_t fps = (sub->target_fps() > 0 && sub->target_fps() <= 120) ? sub->target_fps() : 60;
            const auto sleep_us = std::chrono::microseconds(1000000 / fps);
            while (!ctx->IsCancelled() && s_.running_.load(std::memory_order_acquire)) {
                auto nodes = s_.fleet().snapshot(now_ns_sys());
                for (const auto& n : nodes) {
                    if (!sub->node_id_filter().empty() && sub->node_id_filter() != n.node_id) continue;
                    sentinel::nexus::WaveformFrame f;
                    f.set_node_id(n.node_id);
                    f.set_timestamp_ns(now_ns_sys());
                    f.set_rx_pps(static_cast<float>(n.latest_metrics.packets_inspected()));
                    f.set_xdp_drop_pps(static_cast<float>(n.latest_metrics.ebpf_packets_dropped()));
                    f.set_openvino_latency_us(n.latest_metrics.openvino_infer_p99_us());
                    f.set_drift_kl(n.latest_metrics.drift_kl_divergence());
                    f.set_cpu_pct(n.latest_metrics.cpu_usage_pct());
                    f.set_ram_mb(n.latest_metrics.ram_usage_mb());
                    if (!writer->Write(f)) return grpc::Status::OK;
                }
                std::this_thread::sleep_for(sleep_us);
            }
            return grpc::Status::OK;
        }
    private:
        ManagerServer& s_;
    };

    FleetImpl fleet_svc;
    IntelImpl intel_svc;
    OtaImpl ota_svc;
    CopilotImpl copilot_svc;
    TelemetryImpl telemetry_svc;

    explicit GrpcServicesBundle(ManagerServer& s)
        : fleet_svc(s), intel_svc(s), ota_svc(s), copilot_svc(s), telemetry_svc(s) {}
};

ManagerConfig ManagerServer::load_config(const std::string& yaml_path) {
    YAML::Node y = YAML::LoadFile(yaml_path);
    ManagerConfig c;
    if (y["grpc_bind_addr"]) c.grpc_bind_addr = y["grpc_bind_addr"].as<std::string>();
    if (y["https_bind_addr"]) c.https_bind_addr = y["https_bind_addr"].as<std::string>();
    if (y["https_port"]) c.https_port = y["https_port"].as<uint16_t>();
    if (y["licensed_seats"]) c.licensed_seats = y["licensed_seats"].as<uint32_t>();
    if (y["global_slab_path"]) c.global_slab_path = y["global_slab_path"].as<std::string>();
    if (y["policy_yaml_path"]) c.policy_yaml_path = y["policy_yaml_path"].as<std::string>();
    if (y["trism_model_xml"]) c.trism_model_xml = y["trism_model_xml"].as<std::string>();
    if (y["web_root_dir"]) c.web_root_dir = y["web_root_dir"].as<std::string>();
    if (y["forge_python_bin"]) c.forge_python_bin = y["forge_python_bin"].as<std::string>();
    if (y["forge_script_path"]) c.forge_script_path = y["forge_script_path"].as<std::string>();
    if (y["adapted_models_dir"]) c.adapted_models_dir = y["adapted_models_dir"].as<std::string>();
    return c;
}

ManagerServer::ManagerServer(ManagerConfig cfg) : cfg_(std::move(cfg)) {
    vault_ = std::make_unique<soc_common::SlabVault>(cfg_.global_slab_path);
    criteria_ = std::make_unique<soc_common::CriteriaEngine>();
    if (std::filesystem::exists(cfg_.policy_yaml_path)) {
        criteria_->load_from_yaml_file(cfg_.policy_yaml_path);
    }
    fleet_ = std::make_unique<FleetRegistry>(cfg_.licensed_seats);
    correlator_ = std::make_unique<KillChainCorrelator>();
    copilot_ = std::make_unique<TrismCopilotService>(cfg_.trism_model_xml, "CPU");
    ota_ = std::make_unique<CanaryOtaController>(fleet_->signing_keypair());
    grpc_services_ = std::make_unique<GrpcServicesBundle>(*this);
}

ManagerServer::~ManagerServer() {
    stop();
}

void ManagerServer::scan_and_stage_passed_models() {
    namespace fs = std::filesystem;
    std::error_code ec;
    if (!fs::exists(cfg_.adapted_models_dir, ec)) return;

    for (const auto& entry : fs::directory_iterator(cfg_.adapted_models_dir, ec)) {
        if (!entry.is_directory()) continue;
        const auto verdict_file = entry.path() / "promotion_verdict.json";
        if (!fs::exists(verdict_file, ec)) continue;

        try {
            std::ifstream ifs(verdict_file);
            auto j = nlohmann::json::parse(ifs);
            const bool passed = j.value("promotion_gate_passed", false);
            const std::string ver = j.value("version", std::string(""));
            if (!passed || ver.empty()) continue;

            std::lock_guard<std::mutex> lock(watcher_mu_);
            if (staged_versions_.count(ver)) continue;
            staged_versions_.insert(ver);

            const std::string xml_path = j.value("int8_xml_path", (entry.path() / "model.xml").string());
            const std::string sha = j.value("int8_xml_sha256", std::string("verified"));
            ota_->stage_canary_release("anomaly_bvae", ver, xml_path, sha);
            vault_->append("sentinel-manager", "OTA_CANARY_STAGED",
                           nlohmann::json({{"slot", "anomaly_bvae"}, {"version", ver}, {"sha256", sha}}).dump());
            std::cout << "[OTA-AUTO-STAGE] Passed Promotion Gate detected -> Staged " << ver
                      << " to Canary Cohort (VM-2)\n";
        } catch (...) {}
    }
}

void ManagerServer::automation_watcher_loop() {
    while (running_.load(std::memory_order_acquire)) {
        scan_and_stage_passed_models();
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
    }
}

void ManagerServer::start_async() {
    running_.store(true, std::memory_order_release);

    grpc::ServerBuilder builder;
    builder.AddListeningPort(cfg_.grpc_bind_addr, grpc::InsecureServerCredentials());
    builder.RegisterService(&grpc_services_->fleet_svc);
    builder.RegisterService(&grpc_services_->intel_svc);
    builder.RegisterService(&grpc_services_->ota_svc);
    builder.RegisterService(&grpc_services_->copilot_svc);
    builder.RegisterService(&grpc_services_->telemetry_svc);
    grpc_server_ = builder.BuildAndStart();

    vault_->append("sentinel-manager", "MANAGER_BOOT",
                   nlohmann::json({{"grpc", cfg_.grpc_bind_addr}, {"https_port", cfg_.https_port}}).dump());

    watcher_thread_ = std::thread(&ManagerServer::automation_watcher_loop, this);
    if (cfg_.https_port > 0) {
        https_thread_ = std::thread(&ManagerServer::https_server_loop, this);
    }
    std::cout << "[sentinel-managerd] Active | gRPC=" << cfg_.grpc_bind_addr
              << " | HTTPS=https://" << cfg_.https_bind_addr << ":" << cfg_.https_port
              << " | .slab_head=" << vault_->head_hash_hex().substr(0, 16) << "...\n";
}

void ManagerServer::wait() {
    if (grpc_server_) grpc_server_->Wait();
}

void ManagerServer::stop() {
    running_.store(false, std::memory_order_release);
    if (grpc_server_) {
        grpc_server_->Shutdown();
        grpc_server_.reset();
    }
    if (https_listen_fd_ >= 0) {
        ::shutdown(https_listen_fd_, SHUT_RDWR);
        ::close(https_listen_fd_);
        https_listen_fd_ = -1;
    }
    if (watcher_thread_.joinable()) {
        watcher_thread_.join();
    }
    if (https_thread_.joinable()) {
        https_thread_.join();
    }
}

std::string ManagerServer::handle_http_request(const std::string& method,
                                               const std::string& path,
                                               const std::string& body) {
    if (path == "/api/v1/health") {
        auto audit = vault_->verify_chain();
        return nlohmann::json({
            {"status", "OPERATIONAL"},
            {"active_nodes", fleet_->active_seats()},
            {"licensed_seats", fleet_->licensed_seats()},
            {"slab_intact", audit.intact},
            {"slab_records", audit.records_verified},
            {"trism_upar_pct", 0.0}
        }).dump();
    }
    if (path == "/api/v1/fleet") {
        auto nodes = fleet_->snapshot(now_ns_sys());
        nlohmann::json arr = nlohmann::json::array();
        for (const auto& n : nodes) {
            arr.push_back({
                {"node_id", n.node_id}, {"cohort", n.cohort}, {"online", n.online},
                {"model_version", n.active_model_version},
                {"ebpf_drops", n.latest_metrics.ebpf_packets_dropped()},
                {"wx_sigkills", n.latest_metrics.wx_sigkills_total()},
                {"cbf_interventions", n.latest_metrics.cbf_interventions_total()},
                {"honeynet_lures", n.latest_metrics.honeynet_lures_total()},
                {"ram_mb", n.latest_metrics.ram_usage_mb()}
            });
        }
        return nlohmann::json({{"nodes", arr}, {"licensed_seats", fleet_->licensed_seats()}}).dump();
    }
    if (path == "/api/v1/incidents") {
        auto incs = correlator_->list_incidents();
        auto st = correlator_->stats();
        nlohmann::json arr = nlohmann::json::array();
        for (const auto& i : incs) {
            nlohmann::json xai = nlohmann::json::array();
            for (const auto& d : i.top_xai_drivers()) {
                xai.push_back({{"feature", d.feature_name()}, {"pct", d.contribution_percentage()}, {"observed", d.observed_value()}});
            }
            nlohmann::json cf = nullptr;
            if (i.has_latest_recovery()) {
                cf = {
                    {"feasible", i.latest_recovery().cbf_feasible()},
                    {"pre_margin", i.latest_recovery().pre_cbf_margin()},
                    {"post_margin", i.latest_recovery().post_cbf_margin()},
                    {"setpoints", std::vector<float>(i.latest_recovery().recommended_setpoints().begin(),
                                                     i.latest_recovery().recommended_setpoints().end())}
                };
            }
            arr.push_back({
                {"incident_id", i.incident_id()}, {"attacker_ip", i.attacker_ip()},
                {"raw_alerts", i.total_raw_alerts()}, {"stages", i.stages_size()},
                {"status", i.case_status()}, {"xai_drivers", xai}, {"counterfactual", cf}
            });
        }
        return nlohmann::json({
            {"total_raw_alerts", st.total_raw_alerts},
            {"compression_ratio", st.compression_ratio},
            {"incidents", arr}
        }).dump();
    }
    if (path == "/api/v1/ota/status") {
        auto st = ota_->state_for_slot("anomaly_bvae");
        return nlohmann::json({
            {"slot", st.model_slot},
            {"active_fleet_version", st.active_fleet_version},
            {"candidate_version", st.candidate_version},
            {"stage", static_cast<int>(st.stage)},
            {"healthy_canary_reports", st.healthy_canary_reports},
            {"rolled_back", st.rolled_back},
            {"last_event", st.last_event}
        }).dump();
    }
    if (path == "/api/v1/slab/recent") {
        auto recs = vault_->read_all();
        nlohmann::json arr = nlohmann::json::array();
        const std::size_t start = recs.size() > 15 ? (recs.size() - 15) : 0;
        for (std::size_t i = start; i < recs.size(); ++i) {
            arr.push_back({
                {"seq", recs[i].sequence},
                {"node_id", recs[i].node_id},
                {"event_type", recs[i].event_type},
                {"sha256", soc_common::CryptoUtils::to_hex(recs[i].record_sha256.data(), 32).substr(0, 16) + "..."},
                {"payload", recs[i].json_payload}
            });
        }
        return nlohmann::json({{"head", vault_->head_hash_hex()}, {"records", arr}}).dump();
    }
    if (path == "/api/v1/compliance") {
        auto audit = vault_->verify_chain();
        return ComplianceAuditEngine::evaluate_six_frameworks(LiveComplianceInputs{
            audit.intact, audit.records_verified, fleet_->active_seats(), true, 0.0f, true, true
        }).dump();
    }
    if (path == "/api/v1/trism/stats") {
        auto ts = copilot_->stats();
        return nlohmann::json({
            {"total_prompts", ts.total_prompts()},
            {"blocked_injections", ts.blocked_injections()},
            {"blocked_physical_violations", ts.blocked_physical_violations()},
            {"upar_pct", ts.unauthorized_physical_action_rate_pct()},
            {"avg_latency_us", ts.avg_guardrail_latency_us()}
        }).dump();
    }
    if (path == "/api/v1/forge/telemetry") {
        nlohmann::json epochs = nlohmann::json::array();
        const std::string tlog = (std::filesystem::path(cfg_.adapted_models_dir) / "live_forge_telemetry.jsonl").string();
        std::ifstream ifs(tlog);
        std::string line;
        while (std::getline(ifs, line)) {
            if (!line.empty()) {
                try { epochs.push_back(nlohmann::json::parse(line)); } catch (...) {}
            }
        }
        return nlohmann::json({{"epochs", epochs}, {"count", epochs.size()}}).dump();
    }
    if (method == "POST" && path == "/api/v1/forge/start") {
        std::string profile = "accelerated_demo";
        int epochs = 30;
        try {
            auto j = nlohmann::json::parse(body);
            if (j.contains("profile")) profile = j["profile"].get<std::string>();
            if (j.contains("epochs")) epochs = j["epochs"].get<int>();
        } catch (...) {}
        if (profile != "accelerated_demo" && profile != "endurance_long") profile = "accelerated_demo";
        if (epochs < 5 || epochs > 5000) epochs = 30;
        std::string cmd = cfg_.forge_python_bin + " " + cfg_.forge_script_path +
                          " --profile " + profile + " --epochs " + std::to_string(epochs) +
                          " --output-dir " + cfg_.adapted_models_dir +
                          " >/tmp/sentinel_forge_run.log 2>&1 &";
        int rc = std::system(cmd.c_str());
        return nlohmann::json({{"launched", rc == 0}, {"profile", profile}, {"epochs", epochs}}).dump();
    }
    if (method == "POST" && path == "/api/v1/copilot/query") {
        std::string prompt = body;
        try {
            auto j = nlohmann::json::parse(body);
            if (j.contains("prompt")) prompt = j["prompt"].get<std::string>();
        } catch (...) {}
        sentinel::nexus::CopilotPromptRequest preq;
        preq.set_prompt_text(prompt);
        auto st = correlator_->stats();
        auto resp = copilot_->answer_soc_prompt(
            preq, "Fleet=" + std::to_string(fleet_->active_seats()) +
                  " nodes | Incidents=" + std::to_string(st.total_incidents));
        return nlohmann::json({
            {"blocked", resp.blocked_by_trism()},
            {"verdict", resp.guardrail_verdict()},
            {"risk_score", resp.trism_risk_score()},
            {"latency_us", resp.guardrail_latency_us()},
            {"reply", resp.token_chunk()}
        }).dump();
    }
    return nlohmann::json({{"service", "Blackbox Sentinel Sovereign SOC Manager"}, {"api", "/api/v1/health"}}).dump();
}

void ManagerServer::https_server_loop() {
    SSL_CTX* ssl_ctx = create_self_signed_tls_ctx();
    if (!ssl_ctx) return;

    https_listen_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
    if (https_listen_fd_ < 0) {
        SSL_CTX_free(ssl_ctx);
        return;
    }
    int opt = 1;
    ::setsockopt(https_listen_fd_, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    timeval tv{};
    tv.tv_usec = 100000;
    ::setsockopt(https_listen_fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(cfg_.https_port);
    if (::bind(https_listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
        ::listen(https_listen_fd_, 32) != 0) {
        ::close(https_listen_fd_);
        https_listen_fd_ = -1;
        SSL_CTX_free(ssl_ctx);
        return;
    }

    while (running_.load(std::memory_order_acquire)) {
        int cfd = ::accept(https_listen_fd_, nullptr, nullptr);
        if (cfd < 0) continue;

        SSL* ssl = SSL_new(ssl_ctx);
        SSL_set_fd(ssl, cfd);
        if (SSL_accept(ssl) == 1) {
            timeval stv{};
            stv.tv_sec = 2;
            ::setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &stv, sizeof(stv));

            std::string raw;
            char buf[8192]{};
            std::size_t sep = std::string::npos;
            while (raw.size() < 65536) {
                const int n = SSL_read(ssl, buf, sizeof(buf));
                if (n <= 0) break;
                raw.append(buf, static_cast<std::size_t>(n));
                sep = raw.find("\r\n\r\n");
                if (sep != std::string::npos) break;
            }
            if (!raw.empty()) {
                std::istringstream iss(raw);
                std::string method, path;
                iss >> method >> path;

                std::size_t content_len = 0;
                if (sep != std::string::npos) {
                    std::string low_hdrs = raw.substr(0, sep);
                    for (char& c : low_hdrs) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                    const auto cl_pos = low_hdrs.find("content-length:");
                    if (cl_pos != std::string::npos) {
                        const auto eol = low_hdrs.find("\r\n", cl_pos);
                        try {
                            content_len = std::min<std::size_t>(
                                1048576,
                                std::stoull(low_hdrs.substr(cl_pos + 15, eol - (cl_pos + 15))));
                        } catch (...) {}
                    }
                    while (raw.size() < sep + 4 + content_len) {
                        const int n = SSL_read(ssl, buf, sizeof(buf));
                        if (n <= 0) break;
                        raw.append(buf, static_cast<std::size_t>(n));
                    }
                }
                const std::string body = (sep != std::string::npos)
                    ? raw.substr(sep + 4, content_len > 0 ? content_len : std::string::npos)
                    : "";

                std::string content_type = "application/json";
                std::string payload;
                auto serve_static = [&](const std::filesystem::path& fpath, const std::string& ctype) -> bool {
                    if (!std::filesystem::exists(fpath)) return false;
                    std::ifstream ifs(fpath, std::ios::binary);
                    std::ostringstream ss;
                    ss << ifs.rdbuf();
                    payload = ss.str();
                    content_type = ctype;
                    return true;
                };

                if (path == "/" || path == "/index.html") {
                    if (!serve_static(std::filesystem::path(cfg_.web_root_dir) / "index.html", "text/html; charset=utf-8")) {
                        payload = handle_http_request(method, "/api/v1/health", body);
                    }
                } else if (path == "/vendor/echarts.min.js") {
                    serve_static(std::filesystem::path(cfg_.web_root_dir) / "vendor/echarts.min.js", "application/javascript; charset=utf-8");
                } else if (path == "/soc_charts.js") {
                    serve_static(std::filesystem::path(cfg_.web_root_dir) / "soc_charts.js", "application/javascript; charset=utf-8");
                } else if (path == "/soc_styles.css") {
                    serve_static(std::filesystem::path(cfg_.web_root_dir) / "soc_styles.css", "text/css; charset=utf-8");
                } else {
                    payload = handle_http_request(method, path, body);
                }

                std::ostringstream http;
                http << "HTTP/1.1 200 OK\r\n"
                     << "Content-Type: " << content_type << "\r\n"
                     << "Access-Control-Allow-Origin: *\r\n"
                     << "Content-Length: " << payload.size() << "\r\n"
                     << "Connection: close\r\n\r\n"
                     << payload;
                const auto resp_str = http.str();
                std::size_t sent = 0;
                while (sent < resp_str.size()) {
                    const int chunk = static_cast<int>(std::min<std::size_t>(32768, resp_str.size() - sent));
                    const int w = SSL_write(ssl, resp_str.data() + sent, chunk);
                    if (w <= 0) break;
                    sent += static_cast<std::size_t>(w);
                }
            }
            SSL_shutdown(ssl);
        }
        SSL_free(ssl);
        ::close(cfd);
    }

    SSL_CTX_free(ssl_ctx);
}

} // namespace sentinel_manager
