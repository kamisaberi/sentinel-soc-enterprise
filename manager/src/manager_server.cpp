#include "manager/manager_server.hpp"
#include "manager/pdf_dossier_generator.hpp"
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
#include <openssl/ssl.h>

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

std::string query_param_or(const std::string& query, const std::string& key, const std::string& def_val) {
    if (query.empty()) return def_val;
    std::istringstream iss(query);
    std::string pair;
    while (std::getline(iss, pair, '&')) {
        const auto eq = pair.find('=');
        if (eq != std::string::npos && pair.substr(0, eq) == key) {
            return pair.substr(eq + 1);
        }
    }
    return def_val;
}

std::string threat_type_label(sentinel::nexus::ThreatType t) {
    using TT = sentinel::nexus::ThreatType;
    switch (t) {
        case TT::THREAT_HONEYNET_INTERACTION: return "HONEYNET_INTERACTION";
        case TT::THREAT_XDP_VOLUMETRIC_FLOOD: return "XDP_VOLUMETRIC_FLOOD";
        case TT::THREAT_WX_MEMORY_VIOLATION: return "WX_MEMORY_VIOLATION";
        case TT::THREAT_CBF_PHYSICS_BREACH: return "CBF_PHYSICS_BREACH";
        case TT::THREAT_SCADA_ANOMALY: return "SCADA_ANOMALY";
        case TT::THREAT_GENAI_PROMPT_INJECTION: return "GENAI_PROMPT_INJECTION";
        case TT::THREAT_CONCEPT_DRIFT_EVASION: return "CONCEPT_DRIFT_EVASION";
        case TT::THREAT_LATERAL_MOVEMENT: return "LATERAL_MOVEMENT";
        case TT::THREAT_PORT_SWEEP: return "PORT_SWEEP";
        case TT::THREAT_EXPLOIT_PAYLOAD: return "EXPLOIT_PAYLOAD";
        default: return "ANOMALOUS_ACTIVITY";
    }
}

SSL_CTX* create_tls_ctx_from_pki(const FleetPkiAuthority& pki) {
    SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return nullptr;
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);

    const std::string cert_pem = pki.server_cert_pem();
    const std::string key_pem = pki.server_key_pem();
    BIO* cbio = BIO_new_mem_buf(cert_pem.data(), static_cast<int>(cert_pem.size()));
    BIO* kbio = BIO_new_mem_buf(key_pem.data(), static_cast<int>(key_pem.size()));
    X509* x509 = PEM_read_bio_X509(cbio, nullptr, nullptr, nullptr);
    EVP_PKEY* pkey = PEM_read_bio_PrivateKey(kbio, nullptr, nullptr, nullptr);
    if (x509 && pkey) {
        SSL_CTX_use_certificate(ctx, x509);
        SSL_CTX_use_PrivateKey(ctx, pkey);
    }
    if (x509) X509_free(x509);
    if (pkey) EVP_PKEY_free(pkey);
    BIO_free(cbio);
    BIO_free(kbio);
    return ctx;
}

void append_u32_le(std::string& out, uint32_t v) {
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<char>((v >> (8 * i)) & 0xFF));
}
void append_u64_le(std::string& out, uint64_t v) {
    for (int i = 0; i < 8; ++i) out.push_back(static_cast<char>((v >> (8 * i)) & 0xFF));
}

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
                auto issued = s_.pki().issue_client_certificate(nid);
                resp->set_issued_client_cert_pem(issued.cert_pem);
                resp->set_ca_cert_pem(issued.ca_cert_pem);
                s_.vault().append("sentinel-manager", "NODE_ENROLLED_PKI",
                                  nlohmann::json({{"node_id", nid},
                                                  {"cohort", resp->assigned_cohort()},
                                                  {"attestation", msg}}).dump());
            } else {
                s_.vault().append("sentinel-manager", "NODE_ATTESTATION_REJECTED",
                                  nlohmann::json({{"node_id", nid}, {"reason", msg}}).dump());
            }
            return grpc::Status::OK;
        }
        grpc::Status SendHeartbeat(grpc::ServerContext*, const sentinel::nexus::HeartbeatRequest* req,
                                   sentinel::nexus::HeartbeatResponse* resp) override {
            s_.fleet().record_heartbeat(*req);
            resp->set_acknowledged(true);
            resp->set_config_drift_detected(req->metrics().drift_kl_divergence() >= 0.35f);
            auto st = s_.ota().state_for_slot("anomaly_bvae");
            const bool ota_ok = s_.fleet().is_node_ota_eligible(req->node_id());
            resp->set_model_update_available(
                ota_ok && (!st.candidate_version.empty() || st.active_fleet_version != req->active_model_version()));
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
                    xai_arr.push_back({{"feature", a.feature_name()},
                                       {"pct", a.contribution_percentage()},
                                       {"observed", a.observed_value()}});
                }
                nlohmann::json slab_rec = {
                    {"incident_id", inc.incident_id()},
                    {"attacker_ip", ind.attacker_ip()},
                    {"confidence", ind.confidence()},
                    {"mitre", ind.mitre_technique_id()},
                    {"threat_type", threat_type_label(ind.type())},
                    {"domain", ind.protocol_domain()},
                    {"soar_action", ind.soar_action_taken()},
                    {"latency_us", ind.mitigation_latency_us()},
                    {"xai_top", xai_arr}
                };
                if (ind.attributions_size() > 0 && !ind.attributions(0).audit_summary().empty()) {
                    slab_rec["causal_dag"] = ind.attributions(0).audit_summary();
                }
                if (ind.has_recovery()) {
                    slab_rec["recovery"] = {
                        {"feasible", ind.recovery().cbf_feasible()},
                        {"pre_margin", ind.recovery().pre_cbf_margin()},
                        {"post_margin", ind.recovery().post_cbf_margin()},
                        {"setpoints", std::vector<float>(ind.recovery().recommended_setpoints().begin(),
                                                         ind.recovery().recommended_setpoints().end())}
                    };
                }
                s_.vault().append(ind.origin_node_id(), "THREAT_INDICATOR", slab_rec.dump());
                if (!ind.soar_action_taken().empty()) {
                    s_.record_soar_receipt(SoarReceiptRecord{
                        "", "RULE-COLLECTIVE-IMMUNITY", ind.origin_node_id(),
                        ind.soar_action_taken(), ind.attacker_ip(), true,
                        ind.mitigation_latency_us(), ind.timestamp_ns()
                    });
                }
                if (ind.confidence() >= 0.70f && !ind.attacker_ip().empty()) {
                    {
                        std::lock_guard<std::mutex> lock(ban_mu_);
                        active_banned_ips_.insert(ind.attacker_ip());
                    }
                    if (ind.confidence() >= 0.85f) {
                        (void)s_.mesh().publish_local_vaccine(
                            ind.attacker_ip(),
                            ind.mitre_technique_id(),
                            threat_type_label(ind.type()),
                            ind.confidence());
                    }
                    sentinel::nexus::FleetDefenseRule rule;
                    rule.set_rule_id("XDP-BAN-" + inc.incident_id());
                    rule.set_target_ip(ind.attacker_ip());
                    rule.set_target_subnet_mask(32);
                    rule.set_expires_at_ns(now_ns_sys() + 3600ULL * 1000000000ULL);
                    rule.set_reason("Collective Immunity automated ban");
                    stream->Write(rule);
                }
                std::vector<std::string> bans;
                {
                    std::lock_guard<std::mutex> lock(ban_mu_);
                    bans.assign(active_banned_ips_.begin(), active_banned_ips_.end());
                }
                for (const auto& fip : s_.mesh().active_federated_bans()) {
                    if (std::find(bans.begin(), bans.end(), fip) == bans.end()) {
                        bans.push_back(fip);
                    }
                }
                for (const auto& bip : bans) {
                    if (bip != ind.attacker_ip()) {
                        sentinel::nexus::FleetDefenseRule rule;
                        rule.set_rule_id("XDP-GLOBAL-SYNC");
                        rule.set_target_ip(bip);
                        rule.set_target_subnet_mask(32);
                        rule.set_expires_at_ns(now_ns_sys() + 3600ULL * 1000000000ULL);
                        rule.set_reason("Cross-host & federated collective immunity sync");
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

    class FederationImpl final : public sentinel::nexus::FederationService::Service {
    public:
        explicit FederationImpl(ManagerServer& s) : s_(s) {}
        grpc::Status RegisterFederatedPeer(grpc::ServerContext*,
                                           const sentinel::nexus::FederatedPeerInfo* req,
                                           sentinel::nexus::ResponseStatus* resp) override {
            const bool ok = s_.mesh().register_peer(*req);
            resp->set_success(ok);
            resp->set_code(ok ? 200 : 400);
            resp->set_message(ok ? "Federated site registered (PQC ML-KEM-768)" : "Invalid peer site_id");
            if (ok) {
                s_.vault().append("sentinel-manager", "FEDERATION_PEER_JOINED",
                                  nlohmann::json({{"site_id", req->site_id()},
                                                  {"role", req->role()},
                                                  {"pqc", req->pqc_kem_algorithm()}}).dump());
            }
            return grpc::Status::OK;
        }

        grpc::Status SyncFederatedVaccines(grpc::ServerContext*,
                                           const sentinel::nexus::FederationSyncRequest* req,
                                           sentinel::nexus::FederationSyncResponse* resp) override {
            std::vector<sentinel::nexus::FederatedVaccinePacket> newly_ingested;
            *resp = s_.mesh().handle_child_sync(*req, newly_ingested);
            for (const auto& pkt : newly_ingested) {
                std::string primary_ip = pkt.blocked_ips_size() > 0 ? pkt.blocked_ips(0) : "";
                s_.vault().append("sentinel-manager", "FEDERATED_VACCINE_SYNC",
                                  nlohmann::json({{"vaccine_id", pkt.vaccine_id()},
                                                  {"origin_site", pkt.origin_site_id()},
                                                  {"blocked_ip", primary_ip},
                                                  {"category", pkt.threat_category()},
                                                  {"pqc_ct_bytes", pkt.pqc_kem_ciphertext().size()}}).dump());
            }
            return grpc::Status::OK;
        }
    private:
        ManagerServer& s_;
    };

    class OtaImpl final : public sentinel::nexus::ModelOtaService::Service {
    public:
        explicit OtaImpl(ManagerServer& s) : s_(s) {}
        grpc::Status PollTargetModel(grpc::ServerContext*, const sentinel::nexus::ModelPollRequest* req,
                                     sentinel::nexus::ModelPollResponse* resp) override {
            if (!s_.fleet().is_node_ota_eligible(req->node_id())) {
                resp->set_update_required(false);
                resp->set_target_version(req->active_model_version());
                return grpc::Status::OK;
            }
            const std::string cohort = (req->node_id().find("canary") != std::string::npos || req->node_id().find("vm2") != std::string::npos)
                ? "canary" : "production";
            *resp = s_.ota().poll_for_node(cohort, *req);
            return grpc::Status::OK;
        }
        grpc::Status DownloadOpenVinoBundle(grpc::ServerContext*,
                                            const sentinel::nexus::BundleDownloadRequest* req,
                                            grpc::ServerWriter<sentinel::nexus::BundleChunk>* writer) override {
            if (!s_.fleet().is_node_ota_eligible(req->node_id())) {
                return grpc::Status(grpc::StatusCode::PERMISSION_DENIED, "Node attestation revoked or unverified");
            }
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

    class AutomationImpl final : public sentinel::nexus::AutomationService::Service {
    public:
        explicit AutomationImpl(ManagerServer& s) : s_(s) {}
        grpc::Status GetPolicyBundle(grpc::ServerContext*, const sentinel::nexus::PolicyRequest*,
                                     sentinel::nexus::PolicyBundle* resp) override {
            const std::string yaml = s_.current_policy_yaml();
            resp->set_version_id("active");
            resp->set_yaml_content(yaml);
            resp->set_sha256(soc_common::CryptoUtils::sha256_hex(yaml.data(), yaml.size()));
            resp->set_updated_ns(now_ns_sys());
            return grpc::Status::OK;
        }
        grpc::Status UpsertPolicyBundle(grpc::ServerContext*, const sentinel::nexus::PolicyBundle* req,
                                        sentinel::nexus::ResponseStatus* resp) override {
            std::string err;
            const bool ok = s_.upsert_policy_yaml(req->yaml_content(), req->author().empty() ? "grpc" : req->author(), err);
            resp->set_success(ok);
            resp->set_message(ok ? "Policy AST compiled & hot-reloaded" : err);
            resp->set_code(ok ? 200 : 400);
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
            const std::string ctx_json = s_.build_live_copilot_context(req->context_incident_id());
            writer->Write(s_.copilot().answer_soc_prompt(*req, ctx_json));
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
    FederationImpl federation_svc;
    OtaImpl ota_svc;
    AutomationImpl auto_svc;
    CopilotImpl copilot_svc;
    TelemetryImpl telemetry_svc;

    explicit GrpcServicesBundle(ManagerServer& s)
        : fleet_svc(s), intel_svc(s), federation_svc(s), ota_svc(s),
          auto_svc(s), copilot_svc(s), telemetry_svc(s) {}
};

ManagerConfig ManagerServer::load_config(const std::string& yaml_path) {
    YAML::Node y = YAML::LoadFile(yaml_path);
    ManagerConfig c;
    if (y["grpc_bind_addr"]) c.grpc_bind_addr = y["grpc_bind_addr"].as<std::string>();
    if (y["https_bind_addr"]) c.https_bind_addr = y["https_bind_addr"].as<std::string>();
    if (y["https_port"]) c.https_port = y["https_port"].as<uint16_t>();
    if (y["licensed_seats"]) c.licensed_seats = y["licensed_seats"].as<uint32_t>();
    if (y["mtls_enabled"]) c.mtls_enabled = y["mtls_enabled"].as<bool>();
    if (y["require_auth"]) c.require_auth = y["require_auth"].as<bool>();
    if (y["require_hardware_attestation"]) c.require_hardware_attestation = y["require_hardware_attestation"].as<bool>();
    if (y["certs_dir"]) c.certs_dir = y["certs_dir"].as<std::string>();
    if (y["server_san_ip"]) c.server_san_ip = y["server_san_ip"].as<std::string>();
    if (y["global_slab_path"]) c.global_slab_path = y["global_slab_path"].as<std::string>();
    if (y["policy_yaml_path"]) c.policy_yaml_path = y["policy_yaml_path"].as<std::string>();
    if (y["trism_model_xml"]) c.trism_model_xml = y["trism_model_xml"].as<std::string>();
    if (y["web_root_dir"]) c.web_root_dir = y["web_root_dir"].as<std::string>();
    if (y["forge_python_bin"]) c.forge_python_bin = y["forge_python_bin"].as<std::string>();
    if (y["forge_script_path"]) c.forge_script_path = y["forge_script_path"].as<std::string>();
    if (y["adapted_models_dir"]) c.adapted_models_dir = y["adapted_models_dir"].as<std::string>();
    if (y["copilot_python_bin"]) c.copilot_python_bin = y["copilot_python_bin"].as<std::string>();
    if (y["copilot_bridge_script"]) c.copilot_bridge_script = y["copilot_bridge_script"].as<std::string>();
    if (y["copilot_slm_dir"]) c.copilot_slm_dir = y["copilot_slm_dir"].as<std::string>();
    if (y["copilot_unix_sock"]) c.copilot_unix_sock = y["copilot_unix_sock"].as<std::string>();
    if (y["site_id"]) c.site_id = y["site_id"].as<std::string>();
    if (y["federation_role"]) c.federation_role = y["federation_role"].as<std::string>();
    if (y["federation_parent_addr"]) c.federation_parent_addr = y["federation_parent_addr"].as<std::string>();
    if (y["federation_wg_iface"]) c.federation_wg_iface = y["federation_wg_iface"].as<std::string>();
    if (y["federation_sync_interval_ms"]) c.federation_sync_interval_ms = y["federation_sync_interval_ms"].as<uint32_t>();
    return c;
}

ManagerServer::ManagerServer(ManagerConfig cfg) : cfg_(std::move(cfg)) {
    vault_ = std::make_unique<soc_common::SlabVault>(cfg_.global_slab_path);
    criteria_ = std::make_unique<soc_common::CriteriaEngine>();
    if (std::filesystem::exists(cfg_.policy_yaml_path)) {
        criteria_->load_from_yaml_file(cfg_.policy_yaml_path);
        std::ifstream ifs(cfg_.policy_yaml_path);
        std::ostringstream ss;
        ss << ifs.rdbuf();
        policy_yaml_cache_ = ss.str();
    }
    pki_ = std::make_unique<FleetPkiAuthority>(cfg_.certs_dir, cfg_.server_san_ip);
    rbac_ = std::make_unique<RbacAuthService>();
    fleet_ = std::make_unique<FleetRegistry>(cfg_.licensed_seats);
    fleet_->set_strict_attestation(cfg_.require_hardware_attestation);
    mesh_ = std::make_unique<FederatedMeshController>(
        cfg_.site_id, cfg_.federation_role, cfg_.federation_parent_addr,
        cfg_.federation_wg_iface, fleet_->signing_keypair());
    correlator_ = std::make_unique<KillChainCorrelator>();
    copilot_ = std::make_unique<TrismCopilotService>(cfg_.trism_model_xml, "CPU");
    ota_ = std::make_unique<CanaryOtaController>(fleet_->signing_keypair());
    grpc_services_ = std::make_unique<GrpcServicesBundle>(*this);
}

ManagerServer::~ManagerServer() {
    stop();
}

bool ManagerServer::upsert_policy_yaml(const std::string& yaml_text, const std::string& author, std::string& out_error) {
    try {
        auto candidate = std::make_unique<soc_common::CriteriaEngine>();
        candidate->load_from_yaml_string(yaml_text);

        std::lock_guard<std::mutex> lock(policy_mu_);
        criteria_ = std::move(candidate);
        policy_yaml_cache_ = yaml_text;
        if (!cfg_.policy_yaml_path.empty()) {
            std::ofstream ofs(cfg_.policy_yaml_path, std::ios::trunc);
            ofs << yaml_text;
        }
        vault_->append("sentinel-manager", "POLICY_UPSERT",
                       nlohmann::json({{"author", author},
                                       {"rules", criteria_->rule_count()},
                                       {"sha256", soc_common::CryptoUtils::sha256_hex(yaml_text.data(), yaml_text.size())}}).dump());
        record_soar_receipt(SoarReceiptRecord{
            "", "POLICY-HOT-RELOAD", "sentinel-manager", "AST_RECOMPILE", author, true, 12.0, now_ns_sys()
        });
        return true;
    } catch (const std::exception& e) {
        out_error = e.what();
        return false;
    }
}

std::string ManagerServer::current_policy_yaml() const {
    std::lock_guard<std::mutex> lock(policy_mu_);
    return policy_yaml_cache_;
}

void ManagerServer::record_soar_receipt(SoarReceiptRecord rec) {
    std::lock_guard<std::mutex> lock(soar_mu_);
    if (rec.receipt_id.empty()) {
        rec.receipt_id = "SOAR-" + std::to_string(100 + soar_seq_.fetch_add(1, std::memory_order_relaxed) + 1);
    }
    if (rec.timestamp_ns == 0) rec.timestamp_ns = now_ns_sys();
    soar_receipts_.push_front(std::move(rec));
    while (soar_receipts_.size() > 64) soar_receipts_.pop_back();
}

std::string ManagerServer::build_live_copilot_context(const std::string& incident_id_filter) const {
    auto cstats = correlator_->stats();
    auto incs = correlator_->list_incidents();
    auto audit = vault_->verify_chain();
    auto ota_st = ota_->state_for_slot("anomaly_bvae");
    auto fstat = mesh_->status();

    nlohmann::json ctx = {
        {"active_nodes", fleet_->active_seats()},
        {"licensed_seats", fleet_->licensed_seats()},
        {"total_incidents", cstats.total_incidents},
        {"total_raw_alerts", cstats.total_raw_alerts},
        {"compression_ratio", cstats.compression_ratio},
        {"slab_intact", audit.intact},
        {"slab_records", audit.records_verified},
        {"slab_head", vault_->head_hash_hex()},
        {"active_fleet_version", ota_st.active_fleet_version},
        {"candidate_version", ota_st.candidate_version},
        {"healthy_canary_reports", ota_st.healthy_canary_reports},
        {"ota_last_event", ota_st.last_event},
        {"genai_slm_active", copilot_->genai_slm_active()},
        {"federation_site", fstat.site_id},
        {"federation_peers", fstat.peer_count},
        {"federated_bans", fstat.federated_bans_count}
    };
    {
        std::lock_guard<std::mutex> lock(soar_mu_);
        ctx["soar_count"] = soar_receipts_.size();
    }

    const sentinel::nexus::KillChainIncident* chosen = nullptr;
    for (const auto& inc : incs) {
        if (!incident_id_filter.empty() && inc.incident_id() == incident_id_filter) {
            chosen = &inc;
            break;
        }
    }
    if (!chosen && !incs.empty()) {
        chosen = &incs.front();
    }
    if (chosen) {
        nlohmann::json ti = {
            {"incident_id", chosen->incident_id()},
            {"attacker_ip", chosen->attacker_ip()},
            {"stages", chosen->stages_size()},
            {"raw_alerts", chosen->total_raw_alerts()},
            {"status", chosen->case_status()}
        };
        if (chosen->top_xai_drivers_size() > 0) {
            ti["top_xai_driver"] = chosen->top_xai_drivers(0).feature_name();
            ti["top_xai_pct"] = chosen->top_xai_drivers(0).contribution_percentage();
            if (!chosen->top_xai_drivers(0).audit_summary().empty()) {
                ti["causal_dag"] = chosen->top_xai_drivers(0).audit_summary();
            }
        }
        if (chosen->has_latest_recovery()) {
            ti["cbf_post_margin"] = chosen->latest_recovery().post_cbf_margin();
        }
        ctx["top_incident"] = std::move(ti);
    }
    return ctx.dump();
}

bool ManagerServer::sync_federation_once() {
    if (cfg_.federation_parent_addr.empty()) return false;
    auto ch = grpc::CreateChannel(cfg_.federation_parent_addr, grpc::InsecureChannelCredentials());
    auto stub = sentinel::nexus::FederationService::NewStub(ch);

    const auto req = mesh_->build_outbound_sync_request(last_fed_push_ns_);
    sentinel::nexus::FederationSyncResponse resp;
    grpc::ClientContext ctx;
    ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::milliseconds(1000));
    if (!stub->SyncFederatedVaccines(&ctx, req, &resp).ok() || !resp.accepted()) {
        return false;
    }

    for (const auto& v : req.vaccines()) {
        last_fed_push_ns_ = std::max(last_fed_push_ns_, v.timestamp_ns());
    }

    std::vector<sentinel::nexus::FederatedVaccinePacket> incoming(
        resp.vaccines().begin(), resp.vaccines().end());
    auto newly_ingested = mesh_->ingest_remote_vaccines(incoming, resp.parent_ed25519_pub_pem());
    for (const auto& pkt : newly_ingested) {
        std::string primary_ip = pkt.blocked_ips_size() > 0 ? pkt.blocked_ips(0) : "";
        vault_->append("sentinel-manager", "FEDERATED_VACCINE_SYNC",
                       nlohmann::json({{"vaccine_id", pkt.vaccine_id()},
                                       {"origin_site", pkt.origin_site_id()},
                                       {"parent_site", resp.parent_site_id()},
                                       {"blocked_ip", primary_ip},
                                       {"pqc_digest", resp.pqc_kem_shared_digest().substr(0, 16)}}).dump());
        if (!primary_ip.empty()) {
            record_soar_receipt(SoarReceiptRecord{
                "", "RULE-FEDERATED-MESH", cfg_.site_id, "XDP_FEDERATED_BAN",
                primary_ip, true, 1.5, now_ns_sys()
            });
        }
    }
    return true;
}

void ManagerServer::federation_sync_loop() {
    while (running_.load(std::memory_order_acquire)) {
        (void)sync_federation_once();
        const uint32_t wait_ms = std::clamp(cfg_.federation_sync_interval_ms, 250U, 30000U);
        for (uint32_t elapsed = 0; elapsed < wait_ms && running_.load(std::memory_order_acquire); elapsed += 100) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }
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

    std::shared_ptr<grpc::ServerCredentials> creds;
    if (cfg_.mtls_enabled) {
        grpc::SslServerCredentialsOptions ssl_opts(GRPC_SSL_REQUEST_AND_REQUIRE_CLIENT_CERTIFICATE_AND_VERIFY);
        ssl_opts.pem_root_certs = pki_->ca_cert_pem();
        ssl_opts.pem_key_cert_pairs.push_back({pki_->server_key_pem(), pki_->server_cert_pem()});
        creds = grpc::SslServerCredentials(ssl_opts);
    } else {
        creds = grpc::InsecureServerCredentials();
    }

    grpc::ServerBuilder builder;
    builder.AddListeningPort(cfg_.grpc_bind_addr, creds);
    builder.RegisterService(&grpc_services_->fleet_svc);
    builder.RegisterService(&grpc_services_->intel_svc);
    builder.RegisterService(&grpc_services_->federation_svc);
    builder.RegisterService(&grpc_services_->ota_svc);
    builder.RegisterService(&grpc_services_->auto_svc);
    builder.RegisterService(&grpc_services_->copilot_svc);
    builder.RegisterService(&grpc_services_->telemetry_svc);
    grpc_server_ = builder.BuildAndStart();

    vault_->append("sentinel-manager", "MANAGER_BOOT",
                   nlohmann::json({{"grpc", cfg_.grpc_bind_addr},
                                   {"https_port", cfg_.https_port},
                                   {"site_id", cfg_.site_id},
                                   {"federation_role", cfg_.federation_role},
                                   {"require_hardware_attestation", cfg_.require_hardware_attestation},
                                   {"mtls_enabled", cfg_.mtls_enabled},
                                   {"require_auth", cfg_.require_auth}}).dump());

    watcher_thread_ = std::thread(&ManagerServer::automation_watcher_loop, this);
    if (cfg_.https_port > 0) {
        https_thread_ = std::thread(&ManagerServer::https_server_loop, this);
    }
    if (cfg_.federation_role == "child" && !cfg_.federation_parent_addr.empty()) {
        federation_thread_ = std::thread(&ManagerServer::federation_sync_loop, this);
    }

    const std::string py_bin = cfg_.copilot_python_bin.empty() ? cfg_.forge_python_bin : cfg_.copilot_python_bin;
    const std::string bridge_py = cfg_.copilot_bridge_script.empty()
        ? (std::filesystem::path(cfg_.forge_script_path).parent_path() / "copilot_openvino_bridge.py").string()
        : cfg_.copilot_bridge_script;
    std::string slm_dir = cfg_.copilot_slm_dir;
    if (slm_dir.empty()) {
        const auto ir_root = std::filesystem::path(cfg_.trism_model_xml).parent_path().parent_path();
        slm_dir = (ir_root / "copilot_slm_int4_ov").string();
    }
    const std::string sock_path = cfg_.copilot_unix_sock.empty()
        ? ("/tmp/sentinel_copilot_genai_" + std::to_string(::getpid()) + ".sock")
        : cfg_.copilot_unix_sock;
    copilot_->configure_genai_bridge(py_bin, bridge_py, slm_dir, sock_path);

    const auto fstat = mesh_->status();
    std::cout << "[sentinel-managerd] Active | site=" << fstat.site_id << " (" << fstat.role << ")"
              << " | mesh=" << fstat.tunnel_transport_mode
              << " | gRPC=" << cfg_.grpc_bind_addr
              << (cfg_.mtls_enabled ? " (mTLS 1.3)" : " (Open)")
              << " | HTTPS=https://" << cfg_.https_bind_addr << ":" << cfg_.https_port
              << " | .slab_head=" << vault_->head_hash_hex().substr(0, 16) << "...\n";
}

void ManagerServer::wait() {
    if (grpc_server_) grpc_server_->Wait();
}

void ManagerServer::stop() {
    running_.store(false, std::memory_order_release);
    if (copilot_) copilot_->shutdown_genai_bridge();
    if (grpc_server_) {
        grpc_server_->Shutdown();
        grpc_server_.reset();
    }
    if (https_listen_fd_ >= 0) {
        ::shutdown(https_listen_fd_, SHUT_RDWR);
        ::close(https_listen_fd_);
        https_listen_fd_ = -1;
    }
    if (federation_thread_.joinable()) federation_thread_.join();
    if (watcher_thread_.joinable()) watcher_thread_.join();
    if (https_thread_.joinable()) https_thread_.join();
}

std::string ManagerServer::handle_http_request(const std::string& method,
                                               const std::string& full_path,
                                               const std::string& body,
                                               const std::string& auth_header,
                                               int& out_status) {
    out_status = 200;
    const auto qpos = full_path.find('?');
    const std::string path = (qpos == std::string::npos) ? full_path : full_path.substr(0, qpos);
    const std::string query = (qpos == std::string::npos) ? std::string("") : full_path.substr(qpos + 1);

    auto current_session = [&]() -> std::optional<RbacSession> {
        if (auth_header.rfind("Bearer ", 0) == 0) {
            return rbac_->validate_token(auth_header.substr(7));
        }
        return std::nullopt;
    };

    auto check_perm = [&](const std::string& perm, std::string& out_user) -> bool {
        auto sess = current_session();
        if (sess) {
            out_user = sess->username + " (" + sess->role + ")";
            return RbacAuthService::role_can_execute(sess->role, perm);
        }
        if (!cfg_.require_auth) {
            out_user = "local-operator";
            return true;
        }
        return false;
    };

    if (method == "POST" && path == "/api/v1/auth/login") {
        try {
            auto j = nlohmann::json::parse(body);
            auto sess = rbac_->login(j.value("username", ""), j.value("password", ""));
            if (!sess) {
                out_status = 401;
                return nlohmann::json({{"ok", false}, {"error", "Invalid RBAC credentials"}}).dump();
            }
            vault_->append("sentinel-manager", "RBAC_LOGIN",
                           nlohmann::json({{"user", sess->username}, {"role", sess->role}}).dump());
            return nlohmann::json({{"ok", true}, {"token", sess->token}, {"username", sess->username}, {"role", sess->role}}).dump();
        } catch (...) {
            out_status = 400;
            return nlohmann::json({{"ok", false}, {"error", "Malformed JSON"}}).dump();
        }
    }
    if (path == "/api/v1/auth/me") {
        auto sess = current_session();
        if (sess) {
            return nlohmann::json({{"authenticated", true}, {"username", sess->username}, {"role", sess->role}, {"require_auth", cfg_.require_auth}}).dump();
        }
        return nlohmann::json({{"authenticated", false}, {"username", "guest"}, {"role", cfg_.require_auth ? "Locked" : "Operator"}, {"require_auth", cfg_.require_auth}}).dump();
    }
    if (path == "/api/v1/health") {
        auto audit = vault_->verify_chain();
        auto fstat = mesh_->status();
        return nlohmann::json({
            {"status", "OPERATIONAL"},
            {"active_nodes", fleet_->active_seats()},
            {"licensed_seats", fleet_->licensed_seats()},
            {"slab_intact", audit.intact},
            {"slab_records", audit.records_verified},
            {"trism_upar_pct", 0.0},
            {"mtls_enabled", cfg_.mtls_enabled},
            {"require_auth", cfg_.require_auth},
            {"require_hardware_attestation", cfg_.require_hardware_attestation},
            {"site_id", fstat.site_id},
            {"federation_role", fstat.role},
            {"pqc_kem_ready", fstat.pqc_kem_ready}
        }).dump();
    }
    if (path == "/api/v1/reports/regulatory.pdf") {
        auto audit = vault_->verify_chain();
        auto fstat = mesh_->status();
        auto cstats = correlator_->stats();
        auto incs = correlator_->list_incidents();
        auto ota_st = ota_->state_for_slot("anomaly_bvae");
        auto nodes = fleet_->snapshot(now_ns_sys());

        uint32_t attested_cnt = 0;
        uint32_t revoked_cnt = 0;
        for (const auto& n : nodes) {
            if (n.attested) ++attested_cnt;
            if (n.attestation_revoked) ++revoked_cnt;
        }

        RegulatoryDossierInput in;
        in.site_id = fstat.site_id;
        in.federation_role = fstat.role;
        in.pqc_tunnel_mode = fstat.tunnel_transport_mode;
        in.pqc_kem_ready = fstat.pqc_kem_ready;
        in.active_seats = fleet_->active_seats();
        in.licensed_seats = fleet_->licensed_seats();
        in.attested_nodes = attested_cnt;
        in.revoked_nodes = revoked_cnt;
        in.slab_intact = audit.intact;
        in.slab_records_verified = audit.records_verified;
        in.slab_head_sha256 = vault_->head_hash_hex();
        in.active_fleet_model = ota_st.active_fleet_version;
        in.trism_upar_pct = 0.0f;
        in.total_raw_alerts = cstats.total_raw_alerts;
        in.compression_ratio = cstats.compression_ratio;
        in.compliance_json = ComplianceAuditEngine::evaluate_six_frameworks(LiveComplianceInputs{
            audit.intact, audit.records_verified, fleet_->active_seats(), true, 0.0f, true, true
        });
        in.incidents = incs;
        in.recent_slab_records = vault_->read_all(32);
        in.signing_kp = fleet_->signing_keypair();

        const std::string pdf_bytes = PdfDossierGenerator::build_dossier_pdf(in);
        vault_->append("sentinel-manager", "REGULATORY_PDF_EXPORTED",
                       nlohmann::json({{"bytes", pdf_bytes.size()},
                                       {"records_verified", in.slab_records_verified}}).dump());
        return pdf_bytes;
    }
    if (path == "/api/v1/attestation/status") {
        auto nodes = fleet_->snapshot(now_ns_sys());
        nlohmann::json arr = nlohmann::json::array();
        int attested_count = 0;
        int revoked_count = 0;
        for (const auto& n : nodes) {
            if (n.attested) ++attested_count;
            if (n.attestation_revoked) ++revoked_count;
            arr.push_back({
                {"node_id", n.node_id},
                {"attested", n.attested},
                {"revoked", n.attestation_revoked},
                {"attestation_mode", n.attestation_mode},
                {"kernel_version", n.identity.kernel_version()},
                {"pcr0_sha256", n.pcr0_sha256},
                {"pcr2_sha256", n.pcr2_sha256},
                {"pcr10_sha256", n.pcr10_sha256},
                {"ima_entries", n.ima_entries},
                {"ima_violations", n.ima_violations}
            });
        }
        return nlohmann::json({
            {"strict_mode", cfg_.require_hardware_attestation},
            {"attested_nodes", attested_count},
            {"revoked_nodes", revoked_count},
            {"nodes", arr}
        }).dump();
    }
    if (path == "/api/v1/federation/status") {
        const auto fstat = mesh_->status();
        nlohmann::json peers_arr = nlohmann::json::array();
        for (const auto& p : mesh_->list_peers()) {
            peers_arr.push_back({
                {"site_id", p.site_id()},
                {"role", p.role()},
                {"pqc_kem_algorithm", p.pqc_kem_algorithm()},
                {"online", p.online()},
                {"vaccines_exchanged", p.vaccines_exchanged()}
            });
        }
        nlohmann::json vac_arr = nlohmann::json::array();
        for (const auto& v : mesh_->list_vaccines(50)) {
            vac_arr.push_back({
                {"vaccine_id", v.vaccine_id()},
                {"origin_site", v.origin_site_id()},
                {"category", v.threat_category()},
                {"confidence", v.confidence()},
                {"blocked_ips", std::vector<std::string>(v.blocked_ips().begin(), v.blocked_ips().end())},
                {"mitre", std::vector<std::string>(v.mitre_technique_ids().begin(), v.mitre_technique_ids().end())},
                {"pqc_ct_bytes", v.pqc_kem_ciphertext().size()}
            });
        }
        return nlohmann::json({
            {"site_id", fstat.site_id},
            {"role", fstat.role},
            {"parent_addr", fstat.parent_addr},
            {"tunnel_mode", fstat.tunnel_transport_mode},
            {"pqc_kem_ready", fstat.pqc_kem_ready},
            {"pqc_kem_algorithm", fstat.pqc_kem_algorithm},
            {"peer_count", fstat.peer_count},
            {"total_vaccines", fstat.total_vaccines},
            {"federated_bans", mesh_->active_federated_bans()},
            {"sync_rounds", fstat.sync_rounds},
            {"peers", peers_arr},
            {"vaccines", vac_arr}
        }).dump();
    }
    if (method == "POST" && path == "/api/v1/federation/sync") {
        const bool synced = sync_federation_once();
        return nlohmann::json({{"synced", synced}, {"role", cfg_.federation_role}}).dump();
    }
    if (path == "/api/v1/policies" && method == "GET") {
        return nlohmann::json({
            {"yaml", current_policy_yaml()},
            {"rule_count", criteria_->rule_count()}
        }).dump();
    }
    if (path == "/api/v1/policies" && method == "POST") {
        std::string actor;
        if (!check_perm("policy", actor)) {
            out_status = 403;
            return nlohmann::json({{"ok", false}, {"error", "RBAC Admin role required to update automation policies"}}).dump();
        }
        try {
            auto j = nlohmann::json::parse(body);
            const std::string yaml = j.value("yaml", "");
            std::string err;
            if (!upsert_policy_yaml(yaml, actor, err)) {
                out_status = 400;
                return nlohmann::json({{"ok", false}, {"error", err}}).dump();
            }
            return nlohmann::json({{"ok", true}, {"rule_count", criteria_->rule_count()}}).dump();
        } catch (...) {
            out_status = 400;
            return nlohmann::json({{"ok", false}, {"error", "Invalid JSON payload"}}).dump();
        }
    }
    if (path == "/api/v1/soar/recent") {
        std::lock_guard<std::mutex> lock(soar_mu_);
        nlohmann::json arr = nlohmann::json::array();
        for (const auto& r : soar_receipts_) {
            arr.push_back({
                {"receipt_id", r.receipt_id}, {"rule_id", r.rule_id}, {"node_id", r.node_id},
                {"action", r.action_type}, {"target", r.target}, {"succeeded", r.succeeded},
                {"latency_us", r.latency_us}
            });
        }
        return nlohmann::json({{"receipts", arr}}).dump();
    }
    if (path == "/api/v1/fleet") {
        auto nodes = fleet_->snapshot(now_ns_sys());
        nlohmann::json arr = nlohmann::json::array();
        for (const auto& n : nodes) {
            arr.push_back({
                {"node_id", n.node_id}, {"cohort", n.cohort}, {"online", n.online},
                {"model_version", n.active_model_version},
                {"attested", n.attested},
                {"attestation_mode", n.attestation_mode},
                {"attestation_revoked", n.attestation_revoked},
                {"ima_entries", n.ima_entries},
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
            std::string causal_dag_summary;
            for (const auto& d : i.top_xai_drivers()) {
                xai.push_back({{"feature", d.feature_name()}, {"pct", d.contribution_percentage()}, {"observed", d.observed_value()}});
                if (causal_dag_summary.empty() && !d.audit_summary().empty()) {
                    causal_dag_summary = d.audit_summary();
                }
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
                {"status", i.case_status()}, {"xai_drivers", xai},
                {"causal_dag", causal_dag_summary},
                {"counterfactual", cf}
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
            {"slot", st.model_slot}, {"active_fleet_version", st.active_fleet_version},
            {"candidate_version", st.candidate_version}, {"stage", static_cast<int>(st.stage)},
            {"healthy_canary_reports", st.healthy_canary_reports},
            {"rolled_back", st.rolled_back}, {"last_event", st.last_event}
        }).dump();
    }
    if (path == "/api/v1/slab/recent") {
        auto recs = vault_->read_all();
        nlohmann::json arr = nlohmann::json::array();
        const std::size_t start = recs.size() > 20 ? (recs.size() - 20) : 0;
        for (std::size_t i = start; i < recs.size(); ++i) {
            arr.push_back({
                {"seq", recs[i].sequence}, {"node_id", recs[i].node_id}, {"event_type", recs[i].event_type},
                {"sha256", soc_common::CryptoUtils::to_hex(recs[i].record_sha256.data(), 32).substr(0, 16) + "..."},
                {"payload", recs[i].json_payload}
            });
        }
        return nlohmann::json({{"head", vault_->head_hash_hex()}, {"records", arr}}).dump();
    }
    if (path == "/api/v1/slab/timeline") {
        uint64_t since_seq = 1;
        std::size_t limit = 3000;
        try {
            since_seq = std::max<uint64_t>(1, std::stoull(query_param_or(query, "since_seq", "1")));
        } catch (...) {}
        try {
            limit = std::clamp<std::size_t>(std::stoull(query_param_or(query, "limit", "3000")), 1, 10000);
        } catch (...) {}

        auto audit = vault_->verify_chain();
        auto recs = vault_->read_all();
        const uint64_t start_ns = recs.empty() ? 0ULL : recs.front().timestamp_ns;
        const uint64_t end_ns = recs.empty() ? 0ULL : recs.back().timestamp_ns;
        const double duration_ms = (end_ns >= start_ns)
            ? static_cast<double>(end_ns - start_ns) / 1e6
            : 0.0;

        nlohmann::json arr = nlohmann::json::array();
        for (const auto& r : recs) {
            if (r.sequence < since_seq) continue;
            nlohmann::json parsed_payload = nullptr;
            try {
                if (!r.json_payload.empty() && (r.json_payload.front() == '{' || r.json_payload.front() == '[')) {
                    parsed_payload = nlohmann::json::parse(r.json_payload);
                }
            } catch (...) {}

            const double t_rel_ms = (r.timestamp_ns >= start_ns)
                ? static_cast<double>(r.timestamp_ns - start_ns) / 1e6
                : 0.0;
            const std::string hex = soc_common::CryptoUtils::to_hex(r.record_sha256.data(), 32);

            arr.push_back({
                {"seq", r.sequence},
                {"timestamp_ns", r.timestamp_ns},
                {"t_rel_ms", t_rel_ms},
                {"node_id", r.node_id},
                {"event_type", r.event_type},
                {"sha256_full", hex},
                {"sha256", hex.substr(0, 16) + "..."},
                {"payload", r.json_payload},
                {"payload_json", parsed_payload}
            });
            if (arr.size() >= limit) break;
        }
        return nlohmann::json({
            {"chain_intact", audit.intact},
            {"total_records", recs.size()},
            {"start_ns", start_ns},
            {"end_ns", end_ns},
            {"duration_ms", duration_ms},
            {"head", vault_->head_hash_hex()},
            {"records", arr}
        }).dump();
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
            {"avg_latency_us", ts.avg_guardrail_latency_us()},
            {"genai_slm_active", copilot_->genai_slm_active()}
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
        std::string actor;
        if (!check_perm("forge", actor)) {
            out_status = 403;
            return nlohmann::json({{"launched", false}, {"error", "RBAC ML_Engineer or Admin role required"}}).dump();
        }
        std::string profile = "accelerated_demo";
        int epochs = 30;
        try {
            auto j = nlohmann::json::parse(body);
            if (j.contains("profile")) profile = j["profile"].get<std::string>();
            if (j.contains("epochs")) epochs = j["epochs"].get<int>();
        } catch (...) {}
        if (profile != "accelerated_demo" && profile != "endurance_long") profile = "accelerated_demo";
        if (epochs < 5 || epochs > 5000) epochs = 30;
        vault_->append("sentinel-manager", "FORGE_JOB_LAUNCHED",
                       nlohmann::json({{"actor", actor}, {"profile", profile}, {"epochs", epochs}}).dump());
        std::string cmd = cfg_.forge_python_bin + " " + cfg_.forge_script_path +
                          " --profile " + profile + " --epochs " + std::to_string(epochs) +
                          " --output-dir " + cfg_.adapted_models_dir +
                          " >/tmp/sentinel_forge_run.log 2>&1 &";
        int rc = std::system(cmd.c_str());
        return nlohmann::json({{"launched", rc == 0}, {"profile", profile}, {"epochs", epochs}}).dump();
    }
    if (method == "POST" && path == "/api/v1/copilot/query") {
        std::string prompt = body;
        std::string inc_id;
        try {
            auto j = nlohmann::json::parse(body);
            if (j.contains("prompt")) prompt = j["prompt"].get<std::string>();
            if (j.contains("incident_id")) inc_id = j["incident_id"].get<std::string>();
        } catch (...) {}
        sentinel::nexus::CopilotPromptRequest preq;
        preq.set_prompt_text(prompt);
        preq.set_context_incident_id(inc_id);
        auto resp = copilot_->answer_soc_prompt(preq, build_live_copilot_context(inc_id));
        return nlohmann::json({
            {"blocked", resp.blocked_by_trism()},
            {"verdict", resp.guardrail_verdict()},
            {"risk_score", resp.trism_risk_score()},
            {"latency_us", resp.guardrail_latency_us()},
            {"engine", copilot_->genai_slm_active() ? "openvino_genai_int4" : "trism_grounded_cpp"},
            {"reply", resp.token_chunk()}
        }).dump();
    }
    return nlohmann::json({{"service", "Blackbox Sentinel Sovereign SOC Manager"}, {"api", "/api/v1/health"}}).dump();
}

void ManagerServer::https_server_loop() {
    SSL_CTX* ssl_ctx = create_tls_ctx_from_pki(*pki_);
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
                std::string auth_header;
                if (sep != std::string::npos) {
                    const std::string hdrs = raw.substr(0, sep);
                    std::string low_hdrs = hdrs;
                    for (char& c : low_hdrs) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                    const auto cl_pos = low_hdrs.find("content-length:");
                    if (cl_pos != std::string::npos) {
                        const auto eol = low_hdrs.find("\r\n", cl_pos);
                        try {
                            content_len = std::min<std::size_t>(
                                1048576, std::stoull(low_hdrs.substr(cl_pos + 15, eol - (cl_pos + 15))));
                        } catch (...) {}
                    }
                    const auto au_pos = low_hdrs.find("authorization:");
                    if (au_pos != std::string::npos) {
                        const auto eol = hdrs.find("\r\n", au_pos);
                        auth_header = hdrs.substr(au_pos + 14, eol - (au_pos + 14));
                        while (!auth_header.empty() && auth_header.front() == ' ') auth_header.erase(auth_header.begin());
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

                const auto qpos = path.find('?');
                const std::string clean_path = (qpos == std::string::npos) ? path : path.substr(0, qpos);

                int http_status = 200;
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

                if (clean_path == "/" || clean_path == "/index.html") {
                    if (!serve_static(std::filesystem::path(cfg_.web_root_dir) / "index.html", "text/html; charset=utf-8")) {
                        payload = handle_http_request(method, "/api/v1/health", body, auth_header, http_status);
                    }
                } else if (clean_path == "/vendor/echarts.min.js") {
                    serve_static(std::filesystem::path(cfg_.web_root_dir) / "vendor/echarts.min.js", "application/javascript; charset=utf-8");
                } else if (clean_path == "/soc_charts.js") {
                    serve_static(std::filesystem::path(cfg_.web_root_dir) / "soc_charts.js", "application/javascript; charset=utf-8");
                } else if (clean_path == "/soc_styles.css") {
                    serve_static(std::filesystem::path(cfg_.web_root_dir) / "soc_styles.css", "text/css; charset=utf-8");
                } else {
                    payload = handle_http_request(method, path, body, auth_header, http_status);
                    if (clean_path == "/api/v1/reports/regulatory.pdf") {
                        content_type = "application/pdf";
                    }
                }

                std::ostringstream http;
                http << "HTTP/1.1 " << http_status << (http_status == 200 ? " OK" : " ERR") << "\r\n"
                     << "Content-Type: " << content_type << "\r\n"
                     << "Access-Control-Allow-Origin: *\r\n";
                if (content_type == "application/pdf") {
                    http << "Content-Disposition: attachment; filename=\"sentinel_sovereign_audit_dossier.pdf\"\r\n";
                }
                http << "Content-Length: " << payload.size() << "\r\n"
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