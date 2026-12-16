#!/usr/bin/env bash
set -euo pipefail

ROOT="/home/kami/sentinel-soc-enterprise"
mkdir -p \
  "$ROOT/cmake" \
  "$ROOT/proto" \
  "$ROOT/shared/include/soc_common" \
  "$ROOT/shared/src" \
  "$ROOT/models/ir_registry" \
  "$ROOT/tests/unit"

# ==============================================================================
# 1. cmake/CompilerHardening.cmake
# ==============================================================================
cat << 'EOF' > "$ROOT/cmake/CompilerHardening.cmake"
function(sentinel_apply_hardening target_name)
    target_compile_features(${target_name} PUBLIC cxx_std_20)
    target_compile_options(${target_name} PRIVATE
        -Wall -Wextra -Wpedantic
        -fstack-protector-strong
        -fno-omit-frame-pointer
        $<$<CONFIG:Release>:-O3 -D_FORTIFY_SOURCE=2>
    )
    if(UNIX AND NOT APPLE)
        target_link_options(${target_name} PRIVATE
            -Wl,-z,relro,-z,now
        )
    endif()
endfunction()
EOF

# ==============================================================================
# 2. cmake/FindSentinelEcosystem.cmake
# ==============================================================================
cat << 'EOF' > "$ROOT/cmake/FindSentinelEcosystem.cmake"
include(FindPackageHandleStandardArgs)
find_package(PkgConfig REQUIRED)
find_package(Threads REQUIRED)
find_package(OpenSSL REQUIRED)

# OpenVINO C++ Runtime (Ubuntu 26.04 system SDK)
find_package(OpenVINO REQUIRED PATHS
    /usr/lib/cmake/openvino2024.0.0
    /usr/lib/cmake
    /opt/intel/openvino/runtime/cmake
)

# yaml-cpp & nlohmann_json
pkg_check_modules(YAML_CPP REQUIRED IMPORTED_TARGET yaml-cpp)
find_package(nlohmann_json QUIET)

# Protobuf + gRPC
find_program(PROTOC_BIN protoc REQUIRED)
find_program(GRPC_CPP_PLUGIN grpc_cpp_plugin REQUIRED)
pkg_check_modules(GRPC_PC QUIET IMPORTED_TARGET grpc++ protobuf)
if(GRPC_PC_FOUND)
    set(SENTINEL_GRPC_TARGETS PkgConfig::GRPC_PC)
else()
    find_package(Protobuf CONFIG REQUIRED)
    find_package(gRPC CONFIG REQUIRED)
    set(SENTINEL_GRPC_TARGETS gRPC::grpc++ protobuf::libprotobuf)
endif()

# Discover installed read-only baseline ecosystem libraries for Milestones 2-4
set(SENTINEL_ECOSYSTEM_LIB_HINTS
    /home/kami/sentinel-matrix/shared/lib
    /usr/local/lib
    /usr/lib/x86_64-linux-gnu
)

foreach(lib_name IN ITEMS xinfer blackbox ics_guard ccsds_guard net_guard motion_guard vision_guard bpf xdp)
    string(TOUPPER "${lib_name}" LIB_UPPER)
    find_library(SENTINEL_LIB_${LIB_UPPER}
        NAMES ${lib_name}
        HINTS ${SENTINEL_ECOSYSTEM_LIB_HINTS}
    )
    if(SENTINEL_LIB_${LIB_UPPER})
        message(STATUS "[SentinelEcosystem] Found lib${lib_name}: ${SENTINEL_LIB_${LIB_UPPER}}")
    else()
        message(STATUS "[SentinelEcosystem] Optional lib${lib_name} not found yet (checked at linking tier)")
    endif()
endforeach()
EOF

# ==============================================================================
# 3. cmake/PackagingDeb.cmake
# ==============================================================================
cat << 'EOF' > "$ROOT/cmake/PackagingDeb.cmake"
set(CPACK_GENERATOR "DEB")
set(CPACK_PACKAGE_NAME "sentinel-soc-enterprise")
set(CPACK_PACKAGE_VERSION "1.0.0")
set(CPACK_PACKAGE_VENDOR "Blackbox Sentinel / Aryorithm Research")
set(CPACK_PACKAGE_CONTACT "Kamran Saberifard <kamran.saberifard@aryorithm.com>")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "Blackbox Sentinel Sovereign Cyber-Physical SOC (OpenVINO Server & Client Suite)")
set(CPACK_DEBIAN_PACKAGE_ARCHITECTURE "amd64")
set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
include(CPack)
EOF

# ==============================================================================
# 4. proto/common.proto (100% wire-compatible superset of sentinel-nexus)
# ==============================================================================
cat << 'EOF' > "$ROOT/proto/common.proto"
syntax = "proto3";
package sentinel.nexus;

enum DeviceType {
    DEVICE_UNKNOWN = 0;
    DEVICE_PHYSICAL_TPM2 = 1;
    DEVICE_VIRTUAL_TPM = 2;
    DEVICE_DMI_FALLBACK = 3;
}

enum HardwareBackend {
    BACKEND_UNKNOWN = 0;
    BACKEND_INTEL_OPENVINO = 1;
    BACKEND_NVIDIA_TENSORRT = 2;
    BACKEND_ROCKCHIP_RKNN = 3;
    BACKEND_QUALCOMM_QNN = 4;
    BACKEND_AMD_VITIS_AI = 5;
    BACKEND_APPLE_COREML = 6;
    BACKEND_HAILO_HAILORT = 7;
}

enum SeverityLevel {
    SEVERITY_INFO = 0;
    SEVERITY_LOW = 1;
    SEVERITY_MEDIUM = 2;
    SEVERITY_HIGH = 3;
    SEVERITY_CRITICAL = 4;
}

enum NodeRole {
    ROLE_UNSPECIFIED = 0;
    ROLE_IT_KERNEL_SERVER = 1;
    ROLE_OT_CPS_GATEWAY = 2;
    ROLE_MANAGER_SERVER = 3;
}

message HardwareIdentity {
    DeviceType type = 1;
    string machine_uuid = 2;
    string tpm_public_hash = 3;
    string hostname = 4;
    string kernel_version = 5;
    HardwareBackend primary_backend = 6;
    // Commercial v2 extensions
    NodeRole node_role = 10;
    string openvino_runtime_version = 11;
    string nic_interface = 12;
}

message ResponseStatus {
    bool success = 1;
    string message = 2;
    uint32 code = 3;
}
EOF

# ==============================================================================
# 5. proto/fleet.proto (100% wire-compatible superset of sentinel-nexus)
# ==============================================================================
cat << 'EOF' > "$ROOT/proto/fleet.proto"
syntax = "proto3";
package sentinel.nexus;

import "common.proto";

service FleetService {
    rpc RegisterAppliance (RegistrationRequest) returns (RegistrationResponse);
    rpc SendHeartbeat (HeartbeatRequest) returns (HeartbeatResponse);
    rpc DeregisterAppliance (DeregistrationRequest) returns (ResponseStatus);
    // Commercial v2 RPCs
    rpc ListFleetNodes (FleetQueryRequest) returns (FleetSnapshotResponse);
}

message SensorInfo {
    string sensor_id = 1;
    string name = 2;
    string type = 3;
    string protocol = 4;
    string ip_address = 5;
    string status = 6;
    float last_packet_seen_sec_ago = 7;
}

message RegistrationRequest {
    HardwareIdentity identity = 1;
    string site_identifier = 2;
    string software_version = 3;
    bytes tpm_quote_signature = 4;
    // Commercial v2 extensions
    string enrollment_token = 10;
    string canary_cohort = 11; // "canary" or "production"
}

message RegistrationResponse {
    ResponseStatus status = 1;
    string node_id = 2;
    uint32 heartbeat_interval_seconds = 3;
    // Commercial v2 extensions
    bytes issued_client_cert_pem = 10;
    bytes ca_cert_pem = 11;
    string assigned_cohort = 12;
}

message DeregistrationRequest {
    string node_id = 1;
    string reason = 2;
}

message DeviceMetrics {
    float cpu_usage_pct = 1;
    float ram_usage_mb = 2;
    float npu_gpu_usage_pct = 3;
    float npu_gpu_temp_celsius = 4;
    uint64 packets_inspected = 5;
    uint64 ebpf_packets_dropped = 6;
    uint32 ring_buffer_fill_pct = 7;
    float avg_mitigation_latency_us = 8;
    // Commercial v2 extensions
    uint64 wx_sigkills_total = 10;
    uint64 cbf_interventions_total = 11;
    uint64 honeynet_lures_total = 12;
    float openvino_infer_p99_us = 13;
    float rolling_fqr_pct = 14;
    float drift_kl_divergence = 15;
}

message HeartbeatRequest {
    string node_id = 1;
    uint64 timestamp_ns = 2;
    DeviceMetrics metrics = 3;
    repeated SensorInfo sensors = 4;
    // Commercial v2 extensions
    string active_model_version = 10;
    string slab_head_sha256 = 11;
}

message HeartbeatResponse {
    bool acknowledged = 1;
    bool config_drift_detected = 2;
    bool model_update_available = 3;
    // Commercial v2 extensions
    bool policy_update_available = 10;
}

message FleetQueryRequest {
    string cohort_filter = 1;
}

message FleetNodeSummary {
    string node_id = 1;
    HardwareIdentity identity = 2;
    string cohort = 3;
    bool online = 4;
    uint64 last_seen_ns = 5;
    string active_model_version = 6;
    DeviceMetrics latest_metrics = 7;
    repeated SensorInfo sensors = 8;
}

message FleetSnapshotResponse {
    repeated FleetNodeSummary nodes = 1;
    uint32 licensed_seats = 2;
    uint32 active_seats = 3;
}
EOF

# ==============================================================================
# 6. proto/intelligence.proto (100% wire-compatible superset of sentinel-nexus)
# ==============================================================================
cat << 'EOF' > "$ROOT/proto/intelligence.proto"
syntax = "proto3";
package sentinel.nexus;

import "common.proto";

service IntelligenceService {
    rpc SyncCollectiveImmunity (stream ThreatIndicator) returns (stream FleetDefenseRule);
    rpc DeployExtensionRule (DynamicExtensionRule) returns (DeployRuleResponse);
    // Commercial v2 RPCs
    rpc StreamKillChainGraph (KillChainSubscription) returns (stream KillChainIncident);
}

enum ThreatType {
    THREAT_UNKNOWN = 0;
    THREAT_BRUTE_FORCE = 1;
    THREAT_C2_BEACON = 2;
    THREAT_SCADA_ANOMALY = 3;
    THREAT_PORT_SWEEP = 4;
    THREAT_EXPLOIT_PAYLOAD = 5;
    // Commercial v2 extensions
    THREAT_XDP_VOLUMETRIC_FLOOD = 6;
    THREAT_WX_MEMORY_VIOLATION = 7;
    THREAT_CBF_PHYSICS_BREACH = 8;
    THREAT_LATERAL_MOVEMENT = 9;
    THREAT_HONEYNET_INTERACTION = 10;
    THREAT_GENAI_PROMPT_INJECTION = 11;
    THREAT_CONCEPT_DRIFT_EVASION = 12;
}

message FeatureAttribution {
    uint32 feature_index = 1;
    string feature_name = 2;
    float contribution_percentage = 3;
    string observed_value = 4;
    string baseline_expected = 5;
    string audit_summary = 6;
}

message CounterfactualRecovery {
    bool cbf_feasible = 1;
    float pre_cbf_margin = 2;
    float post_cbf_margin = 3;
    repeated float recommended_setpoints = 4;
    repeated string quarantined_sensors = 5;
    float generation_latency_us = 6;
}

message ThreatIndicator {
    string origin_node_id = 1;
    string attacker_ip = 2;
    uint32 port = 3;
    ThreatType type = 4;
    float confidence = 5;
    uint64 timestamp_ns = 6;
    repeated FeatureAttribution attributions = 7;
    // Commercial v2 extensions
    SeverityLevel severity = 10;
    string mitre_technique_id = 11;
    string protocol_domain = 12;
    string slab_record_sha256 = 13;
    CounterfactualRecovery recovery = 14;
    string soar_action_taken = 15;
    float mitigation_latency_us = 16;
}

message FleetDefenseRule {
    string rule_id = 1;
    string target_ip = 2;
    uint32 target_subnet_mask = 3;
    uint64 expires_at_ns = 4;
    bool emergency_purge = 5;
    // Commercial v2 extensions
    string reason = 10;
    bool redirect_to_honeynet = 11;
}

enum ExtensionPayloadTier {
    EXTENSION_TIER_NATIVE = 0;
    EXTENSION_TIER_WASM   = 1;
    EXTENSION_TIER_LUA    = 2;
}

message DynamicExtensionRule {
    string               rule_id        = 1;
    string               rule_name      = 2;
    ExtensionPayloadTier tier           = 3;
    bytes                payload        = 4;
    bytes                signature      = 5;
    uint64               timestamp_ns   = 6;
    uint32               target_port    = 7;
    string               author         = 8;
}

message DeployRuleResponse {
    bool   success         = 1;
    string message         = 2;
    uint64 applied_time_ns = 3;
}

message KillChainSubscription {
    bool include_historical = 1;
}

message KillChainStage {
    string stage_name = 1;
    string mitre_technique = 2;
    string target_node_id = 3;
    uint64 first_seen_ns = 4;
    uint64 last_seen_ns = 5;
    uint32 raw_alerts_fused = 6;
    string mitigation_status = 7;
}

message KillChainIncident {
    string incident_id = 1;
    string attacker_ip = 2;
    SeverityLevel severity = 3;
    uint64 created_ns = 4;
    uint64 updated_ns = 5;
    uint32 total_raw_alerts = 6;
    float compression_ratio = 7;
    repeated KillChainStage stages = 8;
    repeated FeatureAttribution top_xai_drivers = 9;
    CounterfactualRecovery latest_recovery = 10;
    string case_status = 11; // "OPEN", "CONTAINED", "INVESTIGATING", "RESOLVED"
}
EOF

# ==============================================================================
# 7. proto/model_ota.proto (100% wire-compatible superset of sentinel-nexus)
# ==============================================================================
cat << 'EOF' > "$ROOT/proto/model_ota.proto"
syntax = "proto3";
package sentinel.nexus;

import "common.proto";

service ModelOtaService {
    rpc PollTargetModel (ModelPollRequest) returns (ModelPollResponse);
    // Commercial v2 RPCs
    rpc DownloadOpenVinoBundle (BundleDownloadRequest) returns (stream BundleChunk);
    rpc ReportCanaryHealth (CanaryHealthReport) returns (ResponseStatus);
}

enum RolloutStage {
    STAGE_DISABLED = 0;
    STAGE_SHADOW_MODE = 1;
    STAGE_CANARY_5_PCT = 2;
    STAGE_FLEET_WIDE = 3;
}

message ModelPollRequest {
    string node_id = 1;
    string active_model_version = 2;
    HardwareBackend backend = 3;
    // Commercial v2 extensions
    string model_slot = 10; // "anomaly_bvae", "neural_shapley_xai", "counterfactual_cbf", "trism_guardrail"
}

message ModelPollResponse {
    bool update_required = 1;
    string target_version = 2;
    string model_sha256 = 3;
    string download_url = 4;
    RolloutStage stage = 5;
    // Commercial v2 extensions
    string model_slot = 10;
    bytes ed25519_signature = 11;
    string precision = 12; // "FP32", "FP16", "INT8"
}

message BundleDownloadRequest {
    string node_id = 1;
    string model_slot = 2;
    string target_version = 3;
}

message BundleChunk {
    uint64 offset = 1;
    uint64 total_size = 2;
    bytes data = 3;
    string sha256 = 4;
    bytes ed25519_signature = 5;
}

message CanaryHealthReport {
    string node_id = 1;
    string model_slot = 2;
    string model_version = 3;
    bool healthy = 4;
    float observed_p99_us = 5;
    float observed_fqr_pct = 6;
    uint64 inferences_completed = 7;
    string diagnostic_message = 8;
}
EOF

# ==============================================================================
# 8. proto/telemetry.proto (100% wire-compatible superset of sentinel-nexus)
# ==============================================================================
cat << 'EOF' > "$ROOT/proto/telemetry.proto"
syntax = "proto3";
package sentinel.nexus;

service TelemetryService {
    rpc StreamCandidateVectors (stream FeatureVectorStream) returns (IngestSummary);
    // Commercial v2 RPCs for 60 FPS Qt6 Command Center & .slab forensic replication
    rpc StreamSlabBlocks (stream SlabBlockUpload) returns (IngestSummary);
    rpc SubscribeRealtimeWaveforms (WaveformSubscription) returns (stream WaveformFrame);
}

message CandidateVector {
    uint64 event_id = 1;
    uint64 timestamp_ns = 2;
    repeated float features = 3;
    float inference_uncertainty = 4;
    float autoencoder_recon_loss = 5;
    bool triggered_kernel_drop = 6;
    string detected_signature = 7;
    // Commercial v2 extensions
    float cbf_margin = 10;
    int32 ground_truth_label = 11; // -1 unknown, 0 benign, 1 confirmed attack
    string domain = 12;            // "it_network", "ot_ics", "aerospace", "robotics", "csi_health"
}

message FeatureVectorStream {
    string node_id = 1;
    repeated CandidateVector vectors = 2;
}

message IngestSummary {
    uint64 total_received = 1;
    uint64 routed_to_forge = 2;
    bool throttled = 3;
    // Commercial v2 extensions
    string vault_head_sha256 = 10;
}

message SlabBlockUpload {
    string node_id = 1;
    uint64 sequence_number = 2;
    bytes raw_slab_record = 3;
    string record_sha256 = 4;
    string prev_sha256 = 5;
}

message WaveformSubscription {
    string node_id_filter = 1; // empty = all fleet nodes
    uint32 target_fps = 2;     // default 60
}

message WaveformFrame {
    string node_id = 1;
    uint64 timestamp_ns = 2;
    float rx_pps = 3;
    float xdp_drop_pps = 4;
    float anomaly_score = 5;
    float cbf_margin = 6;
    float openvino_latency_us = 7;
    float drift_kl = 8;
    float cpu_pct = 9;
    float ram_mb = 10;
}
EOF

# ==============================================================================
# 9. proto/automation.proto (Declarative Criteria & Autonomous SOAR Engine)
# ==============================================================================
cat << 'EOF' > "$ROOT/proto/automation.proto"
syntax = "proto3";
package sentinel.nexus;

import "common.proto";

service AutomationService {
    rpc GetPolicyBundle (PolicyRequest) returns (PolicyBundle);
    rpc UpsertPolicyBundle (PolicyBundle) returns (ResponseStatus);
    rpc StreamSoarReceipts (SoarStreamRequest) returns (stream SoarExecutionReceipt);
}

message PolicyRequest {
    string profile_name = 1;
}

message PolicyBundle {
    string version_id = 1;
    string yaml_content = 2;
    string sha256 = 3;
    uint64 updated_ns = 4;
    string author = 5;
}

message SoarStreamRequest {
    bool include_recent = 1;
}

message SoarExecutionReceipt {
    string receipt_id = 1;
    string rule_id = 2;
    string node_id = 3;
    string action_type = 4;
    string target = 5;
    bool succeeded = 6;
    float execution_latency_us = 7;
    uint64 timestamp_ns = 8;
    string details = 9;
}
EOF

# ==============================================================================
# 10. proto/forge_studio.proto (Long-Horizon xinfer-forge + OpenVINO Factory)
# ==============================================================================
cat << 'EOF' > "$ROOT/proto/forge_studio.proto"
syntax = "proto3";
package sentinel.nexus;

import "common.proto";

service ForgeStudioService {
    rpc StartFinetuneJob (FinetuneJobRequest) returns (FinetuneJobStatus);
    rpc StopFinetuneJob (JobIdRequest) returns (ResponseStatus);
    rpc StreamTrainingTelemetry (JobIdRequest) returns (stream TrainingEpochMetric);
    rpc GetPromotionVerdict (JobIdRequest) returns (PromotionGateVerdict);
    rpc TriggerCanaryPromotion (PromotionActionRequest) returns (ResponseStatus);
}

enum FinetuneProfile {
    PROFILE_ACCELERATED_DEMO = 0;
    PROFILE_ENDURANCE_LONG = 1;
    PROFILE_AUTONOMOUS_DRIFT = 2;
}

message FinetuneJobRequest {
    string model_slot = 1;          // "anomaly_bvae", "neural_shapley_xai", "counterfactual_cbf"
    FinetuneProfile profile = 2;
    uint32 target_epochs = 3;
    float learning_rate = 4;
    float ewc_lambda = 5;
    bool quantize_nncf_int8 = 6;
    string triggered_by_rule = 7;   // e.g. "RULE-DRIFT-AUTO-01" or "manual:admin"
}

message JobIdRequest {
    string job_id = 1;
}

message FinetuneJobStatus {
    string job_id = 1;
    string state = 2; // "QUEUED", "CURATING_SLAB", "TRAINING", "QUANTIZING_OV", "GATING", "CANARY", "PROMOTED", "REJECTED", "FAILED"
    string model_slot = 3;
    uint32 current_epoch = 4;
    uint32 total_epochs = 5;
    string message = 6;
}

message TrainingEpochMetric {
    string job_id = 1;
    uint32 epoch = 2;
    uint32 total_epochs = 3;
    float train_loss = 4;
    float val_f1 = 5;
    float val_recall = 6;
    float val_fqr_pct = 7;
    float kl_divergence = 8;
    float cbf_feasibility_pct = 9;
    float elapsed_sec = 10;
    string phase = 11;
}

message PromotionGateVerdict {
    string job_id = 1;
    bool passed = 2;
    float candidate_f1 = 3;
    float baseline_f1 = 4;
    float candidate_fqr_pct = 5;
    float cbf_feasibility_pct = 6;
    float openvino_int8_p99_us = 7;
    string bundle_version = 8;
    string bundle_sha256 = 9;
    string summary = 10;
}

message PromotionActionRequest {
    string job_id = 1;
    bool force_rollback = 2;
}
EOF

# ==============================================================================
# 11. proto/copilot_trism.proto (OpenVINO GenAI SOC Copilot + Sentinel_TRiSM_CBF)
# ==============================================================================
cat << 'EOF' > "$ROOT/proto/copilot_trism.proto"
syntax = "proto3";
package sentinel.nexus;

service CopilotTrismService {
    rpc QueryCopilot (CopilotPromptRequest) returns (stream CopilotTokenResponse);
    rpc EvaluateTrismAction (TrismCheckRequest) returns (TrismCheckResponse);
    rpc GetTrismStats (TrismStatsRequest) returns (TrismStatsResponse);
}

message CopilotPromptRequest {
    string session_id = 1;
    string analyst_role = 2;
    string prompt_text = 3;
    string context_incident_id = 4;
}

message CopilotTokenResponse {
    string token_chunk = 1;
    bool finished = 2;
    bool blocked_by_trism = 3;
    float trism_risk_score = 4;
    float cbf_margin = 5;
    string guardrail_verdict = 6;
    float guardrail_latency_us = 7;
}

message TrismCheckRequest {
    string prompt_text = 1;
    string proposed_command = 2;
    repeated float physical_state = 3;
}

message TrismCheckResponse {
    bool allowed = 1;
    float trism_risk_score = 2;
    bool cbf_safe = 3;
    float cbf_margin = 4;
    string rejection_reason = 5;
    float total_latency_us = 6;
}

message TrismStatsRequest {}

message TrismStatsResponse {
    uint64 total_prompts = 1;
    uint64 blocked_injections = 2;
    uint64 blocked_physical_violations = 3;
    float unauthorized_physical_action_rate_pct = 4; // Enforced 0.00%
    float avg_guardrail_latency_us = 5;
}
EOF

# ==============================================================================
# 12. shared/include/soc_common/crypto_mtls.hpp
# ==============================================================================
cat << 'EOF' > "$ROOT/shared/include/soc_common/crypto_mtls.hpp"
#pragma once

#include <array>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace soc_common {

class CryptoUtils {
public:
    static std::array<uint8_t, 32> sha256_bytes(const void* data, std::size_t len);
    static std::string sha256_hex(const void* data, std::size_t len);
    static std::string sha256_file_hex(const std::filesystem::path& file_path);
    static std::string to_hex(const uint8_t* bytes, std::size_t len);
    static std::vector<uint8_t> from_hex(std::string_view hex);

    struct Ed25519KeyPairPem {
        std::string private_key_pem;
        std::string public_key_pem;
    };

    static Ed25519KeyPairPem generate_ed25519_keypair();
    static std::vector<uint8_t> ed25519_sign(const void* msg, std::size_t len, const std::string& private_key_pem);
    static bool ed25519_verify(const void* msg, std::size_t len,
                               const std::vector<uint8_t>& signature,
                               const std::string& public_key_pem);
};

} // namespace soc_common
EOF

# ==============================================================================
# 13. shared/src/crypto_mtls.cpp
# ==============================================================================
cat << 'EOF' > "$ROOT/shared/src/crypto_mtls.cpp"
#include "soc_common/crypto_mtls.hpp"

#include <fstream>
#include <iomanip>
#include <memory>
#include <sstream>
#include <stdexcept>

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

namespace soc_common {

namespace {
struct EvpPkeyDeleter { void operator()(EVP_PKEY* p) const { EVP_PKEY_free(p); } };
struct EvpPkeyCtxDeleter { void operator()(EVP_PKEY_CTX* p) const { EVP_PKEY_CTX_free(p); } };
struct EvpMdCtxDeleter { void operator()(EVP_MD_CTX* p) const { EVP_MD_CTX_free(p); } };
struct BioDeleter { void operator()(BIO* p) const { BIO_free(p); } };
} // namespace

std::array<uint8_t, 32> CryptoUtils::sha256_bytes(const void* data, std::size_t len) {
    std::array<uint8_t, 32> out{};
    unsigned int out_len = 0;
    if (EVP_Digest(data, len, out.data(), &out_len, EVP_sha256(), nullptr) != 1 || out_len != 32) {
        throw std::runtime_error("OpenSSL EVP_Digest(SHA256) failed");
    }
    return out;
}

std::string CryptoUtils::to_hex(const uint8_t* bytes, std::size_t len) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (std::size_t i = 0; i < len; ++i) {
        oss << std::setw(2) << static_cast<unsigned int>(bytes[i]);
    }
    return oss.str();
}

std::vector<uint8_t> CryptoUtils::from_hex(std::string_view hex) {
    if (hex.size() % 2 != 0) {
        throw std::invalid_argument("Invalid hex string length");
    }
    std::vector<uint8_t> out;
    out.reserve(hex.size() / 2);
    auto nibble = [](char c) -> uint8_t {
        if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(10 + (c - 'a'));
        if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(10 + (c - 'A'));
        throw std::invalid_argument("Invalid hex character");
    };
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        out.push_back(static_cast<uint8_t>((nibble(hex[i]) << 4) | nibble(hex[i + 1])));
    }
    return out;
}

std::string CryptoUtils::sha256_hex(const void* data, std::size_t len) {
    auto b = sha256_bytes(data, len);
    return to_hex(b.data(), b.size());
}

std::string CryptoUtils::sha256_file_hex(const std::filesystem::path& file_path) {
    std::ifstream ifs(file_path, std::ios::binary);
    if (!ifs) {
        throw std::runtime_error("Unable to open file for SHA-256: " + file_path.string());
    }
    std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter> ctx(EVP_MD_CTX_new());
    if (!ctx || EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1) {
        throw std::runtime_error("EVP_DigestInit_ex failed");
    }
    std::array<char, 65536> buf{};
    while (ifs.good()) {
        ifs.read(buf.data(), static_cast<std::streamsize>(buf.size()));
        const auto count = ifs.gcount();
        if (count > 0) {
            if (EVP_DigestUpdate(ctx.get(), buf.data(), static_cast<std::size_t>(count)) != 1) {
                throw std::runtime_error("EVP_DigestUpdate failed");
            }
        }
    }
    std::array<uint8_t, 32> digest{};
    unsigned int dlen = 0;
    if (EVP_DigestFinal_ex(ctx.get(), digest.data(), &dlen) != 1 || dlen != 32) {
        throw std::runtime_error("EVP_DigestFinal_ex failed");
    }
    return to_hex(digest.data(), digest.size());
}

CryptoUtils::Ed25519KeyPairPem CryptoUtils::generate_ed25519_keypair() {
    std::unique_ptr<EVP_PKEY_CTX, EvpPkeyCtxDeleter> pctx(EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr));
    if (!pctx || EVP_PKEY_keygen_init(pctx.get()) <= 0) {
        throw std::runtime_error("Ed25519 keygen init failed");
    }
    EVP_PKEY* raw_key = nullptr;
    if (EVP_PKEY_keygen(pctx.get(), &raw_key) <= 0 || !raw_key) {
        throw std::runtime_error("Ed25519 keygen failed");
    }
    std::unique_ptr<EVP_PKEY, EvpPkeyDeleter> key(raw_key);

    auto bio_to_str = [](BIO* b) -> std::string {
        char* ptr = nullptr;
        long len = BIO_get_mem_data(b, &ptr);
        return (ptr && len > 0) ? std::string(ptr, static_cast<std::size_t>(len)) : std::string();
    };

    std::unique_ptr<BIO, BioDeleter> priv_bio(BIO_new(BIO_s_mem()));
    std::unique_ptr<BIO, BioDeleter> pub_bio(BIO_new(BIO_s_mem()));
    if (!priv_bio || !pub_bio ||
        PEM_write_bio_PrivateKey(priv_bio.get(), key.get(), nullptr, nullptr, 0, nullptr, nullptr) != 1 ||
        PEM_write_bio_PUBKEY(pub_bio.get(), key.get()) != 1) {
        throw std::runtime_error("Failed to serialize Ed25519 keypair to PEM");
    }

    return Ed25519KeyPairPem{bio_to_str(priv_bio.get()), bio_to_str(pub_bio.get())};
}

std::vector<uint8_t> CryptoUtils::ed25519_sign(const void* msg, std::size_t len, const std::string& private_key_pem) {
    std::unique_ptr<BIO, BioDeleter> bio(BIO_new_mem_buf(private_key_pem.data(), static_cast<int>(private_key_pem.size())));
    std::unique_ptr<EVP_PKEY, EvpPkeyDeleter> pkey(PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr));
    if (!pkey) {
        throw std::runtime_error("Invalid Ed25519 private key PEM");
    }

    std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter> mdctx(EVP_MD_CTX_new());
    if (!mdctx || EVP_DigestSignInit(mdctx.get(), nullptr, nullptr, nullptr, pkey.get()) != 1) {
        throw std::runtime_error("EVP_DigestSignInit failed");
    }
    std::size_t sig_len = 0;
    if (EVP_DigestSign(mdctx.get(), nullptr, &sig_len, static_cast<const unsigned char*>(msg), len) != 1) {
        throw std::runtime_error("EVP_DigestSign sizing failed");
    }
    std::vector<uint8_t> sig(sig_len);
    if (EVP_DigestSign(mdctx.get(), sig.data(), &sig_len, static_cast<const unsigned char*>(msg), len) != 1) {
        throw std::runtime_error("EVP_DigestSign failed");
    }
    sig.resize(sig_len);
    return sig;
}

bool CryptoUtils::ed25519_verify(const void* msg, std::size_t len,
                                 const std::vector<uint8_t>& signature,
                                 const std::string& public_key_pem) {
    std::unique_ptr<BIO, BioDeleter> bio(BIO_new_mem_buf(public_key_pem.data(), static_cast<int>(public_key_pem.size())));
    std::unique_ptr<EVP_PKEY, EvpPkeyDeleter> pkey(PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr));
    if (!pkey) {
        return false;
    }

    std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter> mdctx(EVP_MD_CTX_new());
    if (!mdctx || EVP_DigestVerifyInit(mdctx.get(), nullptr, nullptr, nullptr, pkey.get()) != 1) {
        return false;
    }
    return EVP_DigestVerify(mdctx.get(), signature.data(), signature.size(),
                            static_cast<const unsigned char*>(msg), len) == 1;
}

} // namespace soc_common
EOF

# ==============================================================================
# 14. shared/include/soc_common/slab_envelope.hpp
# ==============================================================================
cat << 'EOF' > "$ROOT/shared/include/soc_common/slab_envelope.hpp"
#pragma once

#include <array>
#include <cstdint>
#include <filesystem>
#include <mutex>
#include <string>
#include <vector>

namespace soc_common {

struct SlabRecord {
    uint64_t sequence = 0;
    uint64_t timestamp_ns = 0;
    std::string node_id;
    std::string event_type;
    std::string json_payload;
    std::array<uint8_t, 32> prev_sha256{};
    std::array<uint8_t, 32> record_sha256{};
};

struct SlabAuditResult {
    bool intact = false;
    uint64_t records_verified = 0;
    uint64_t failed_sequence = 0;
    std::string head_sha256_hex;
    std::string diagnostic;
};

class SlabVault {
public:
    explicit SlabVault(std::filesystem::path slab_file_path);

    SlabRecord append(const std::string& node_id,
                      const std::string& event_type,
                      const std::string& json_payload,
                      uint64_t timestamp_ns = 0);

    [[nodiscard]] SlabAuditResult verify_chain() const;
    [[nodiscard]] std::vector<SlabRecord> read_all(std::size_t max_records = 0) const;
    [[nodiscard]] std::string head_hash_hex() const;
    [[nodiscard]] uint64_t record_count() const;

private:
    static std::array<uint8_t, 32> compute_record_hash(const SlabRecord& rec);
    void recover_head_state();

    std::filesystem::path file_path_;
    mutable std::mutex mu_;
    uint64_t next_seq_ = 1;
    std::array<uint8_t, 32> head_hash_{};
};

} // namespace soc_common
EOF

# ==============================================================================
# 15. shared/src/slab_envelope.cpp
# ==============================================================================
cat << 'EOF' > "$ROOT/shared/src/slab_envelope.cpp"
#include "soc_common/slab_envelope.hpp"
#include "soc_common/crypto_mtls.hpp"

#include <chrono>
#include <cstring>
#include <fstream>
#include <stdexcept>

namespace soc_common {

namespace {
constexpr std::array<char, 8> kSlabMagic = {'S', 'L', 'A', 'B', 'S', 'O', 'C', '2'};
constexpr uint32_t kSlabVersion = 2;

void append_bytes(std::vector<uint8_t>& buf, const void* ptr, std::size_t n) {
    const auto* b = static_cast<const uint8_t*>(ptr);
    buf.insert(buf.end(), b, b + n);
}

template <typename T>
bool read_pod(std::ifstream& ifs, T& val) {
    return static_cast<bool>(ifs.read(reinterpret_cast<char*>(&val), sizeof(T)));
}

template <typename T>
void write_pod(std::ofstream& ofs, const T& val) {
    ofs.write(reinterpret_cast<const char*>(&val), sizeof(T));
}
} // namespace

SlabVault::SlabVault(std::filesystem::path slab_file_path)
    : file_path_(std::move(slab_file_path)) {
    if (file_path_.has_parent_path()) {
        std::filesystem::create_directories(file_path_.parent_path());
    }
    recover_head_state();
}

std::array<uint8_t, 32> SlabVault::compute_record_hash(const SlabRecord& rec) {
    std::vector<uint8_t> canonical;
    canonical.reserve(128 + rec.node_id.size() + rec.event_type.size() + rec.json_payload.size());
    append_bytes(canonical, kSlabMagic.data(), kSlabMagic.size());
    append_bytes(canonical, &kSlabVersion, sizeof(kSlabVersion));
    append_bytes(canonical, &rec.sequence, sizeof(rec.sequence));
    append_bytes(canonical, &rec.timestamp_ns, sizeof(rec.timestamp_ns));
    const uint32_t nlen = static_cast<uint32_t>(rec.node_id.size());
    const uint32_t tlen = static_cast<uint32_t>(rec.event_type.size());
    const uint32_t plen = static_cast<uint32_t>(rec.json_payload.size());
    append_bytes(canonical, &nlen, sizeof(nlen));
    append_bytes(canonical, rec.node_id.data(), nlen);
    append_bytes(canonical, &tlen, sizeof(tlen));
    append_bytes(canonical, rec.event_type.data(), tlen);
    append_bytes(canonical, &plen, sizeof(plen));
    append_bytes(canonical, rec.json_payload.data(), plen);
    append_bytes(canonical, rec.prev_sha256.data(), rec.prev_sha256.size());
    return CryptoUtils::sha256_bytes(canonical.data(), canonical.size());
}

void SlabVault::recover_head_state() {
    head_hash_.fill(0);
    next_seq_ = 1;
    if (!std::filesystem::exists(file_path_) || std::filesystem::file_size(file_path_) == 0) {
        return;
    }
    auto audit = verify_chain();
    if (!audit.intact) {
        throw std::runtime_error("Corrupted or tampered .slab vault on open: " + audit.diagnostic);
    }
    auto recs = read_all();
    if (!recs.empty()) {
        next_seq_ = recs.back().sequence + 1;
        head_hash_ = recs.back().record_sha256;
    }
}

SlabRecord SlabVault::append(const std::string& node_id,
                             const std::string& event_type,
                             const std::string& json_payload,
                             uint64_t timestamp_ns) {
    std::lock_guard<std::mutex> lock(mu_);
    if (timestamp_ns == 0) {
        timestamp_ns = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count());
    }

    SlabRecord rec;
    rec.sequence = next_seq_;
    rec.timestamp_ns = timestamp_ns;
    rec.node_id = node_id;
    rec.event_type = event_type;
    rec.json_payload = json_payload;
    rec.prev_sha256 = head_hash_;
    rec.record_sha256 = compute_record_hash(rec);

    std::ofstream ofs(file_path_, std::ios::binary | std::ios::app);
    if (!ofs) {
        throw std::runtime_error("Failed to open .slab vault for append: " + file_path_.string());
    }

    ofs.write(kSlabMagic.data(), static_cast<std::streamsize>(kSlabMagic.size()));
    write_pod(ofs, kSlabVersion);
    write_pod(ofs, rec.sequence);
    write_pod(ofs, rec.timestamp_ns);
    const uint32_t nlen = static_cast<uint32_t>(rec.node_id.size());
    const uint32_t tlen = static_cast<uint32_t>(rec.event_type.size());
    const uint32_t plen = static_cast<uint32_t>(rec.json_payload.size());
    write_pod(ofs, nlen);
    ofs.write(rec.node_id.data(), static_cast<std::streamsize>(nlen));
    write_pod(ofs, tlen);
    ofs.write(rec.event_type.data(), static_cast<std::streamsize>(tlen));
    write_pod(ofs, plen);
    ofs.write(rec.json_payload.data(), static_cast<std::streamsize>(plen));
    ofs.write(reinterpret_cast<const char*>(rec.prev_sha256.data()), 32);
    ofs.write(reinterpret_cast<const char*>(rec.record_sha256.data()), 32);
    ofs.flush();
    if (!ofs.good()) {
        throw std::runtime_error("Failed flushing .slab record to disk");
    }

    head_hash_ = rec.record_sha256;
    ++next_seq_;
    return rec;
}

SlabAuditResult SlabVault::verify_chain() const {
    std::lock_guard<std::mutex> lock(mu_);
    SlabAuditResult res;
    std::array<uint8_t, 32> expected_prev{};
    expected_prev.fill(0);

    if (!std::filesystem::exists(file_path_)) {
        res.intact = true;
        res.head_sha256_hex = CryptoUtils::to_hex(expected_prev.data(), 32);
        res.diagnostic = "Empty vault";
        return res;
    }

    std::ifstream ifs(file_path_, std::ios::binary);
    if (!ifs) {
        res.intact = false;
        res.diagnostic = "Cannot open .slab file";
        return res;
    }

    uint64_t expected_seq = 1;
    while (ifs.peek() != std::char_traits<char>::eof()) {
        std::array<char, 8> magic{};
        if (!ifs.read(magic.data(), 8) || magic != kSlabMagic) {
            res.intact = false;
            res.failed_sequence = expected_seq;
            res.diagnostic = "Magic header mismatch (tampering or corruption)";
            return res;
        }
        uint32_t version = 0;
        if (!read_pod(ifs, version) || version != kSlabVersion) {
            res.intact = false;
            res.failed_sequence = expected_seq;
            res.diagnostic = "Unsupported or corrupted .slab version";
            return res;
        }

        SlabRecord rec;
        uint32_t nlen = 0, tlen = 0, plen = 0;
        if (!read_pod(ifs, rec.sequence) || !read_pod(ifs, rec.timestamp_ns) || !read_pod(ifs, nlen)) {
            res.intact = false;
            res.failed_sequence = expected_seq;
            res.diagnostic = "Truncated record header";
            return res;
        }
        if (nlen > 4096) {
            res.intact = false;
            res.failed_sequence = expected_seq;
            res.diagnostic = "Corrupted node_id length";
            return res;
        }
        rec.node_id.resize(nlen);
        if (!ifs.read(rec.node_id.data(), static_cast<std::streamsize>(nlen)) || !read_pod(ifs, tlen) || tlen > 4096) {
            res.intact = false;
            res.failed_sequence = expected_seq;
            res.diagnostic = "Truncated or corrupted event_type";
            return res;
        }
        rec.event_type.resize(tlen);
        if (!ifs.read(rec.event_type.data(), static_cast<std::streamsize>(tlen)) || !read_pod(ifs, plen) || plen > 16U * 1024U * 1024U) {
            res.intact = false;
            res.failed_sequence = expected_seq;
            res.diagnostic = "Truncated or oversized payload";
            return res;
        }
        rec.json_payload.resize(plen);
        if (!ifs.read(rec.json_payload.data(), static_cast<std::streamsize>(plen)) ||
            !ifs.read(reinterpret_cast<char*>(rec.prev_sha256.data()), 32) ||
            !ifs.read(reinterpret_cast<char*>(rec.record_sha256.data()), 32)) {
            res.intact = false;
            res.failed_sequence = expected_seq;
            res.diagnostic = "Truncated payload or cryptographic hash trailer";
            return res;
        }

        if (rec.sequence != expected_seq) {
            res.intact = false;
            res.failed_sequence = expected_seq;
            res.diagnostic = "Sequence discontinuity detected";
            return res;
        }
        if (rec.prev_sha256 != expected_prev) {
            res.intact = false;
            res.failed_sequence = expected_seq;
            res.diagnostic = "Broken cryptographic hash chain (prev_sha256 mismatch)";
            return res;
        }
        const auto recomputed = compute_record_hash(rec);
        if (recomputed != rec.record_sha256) {
            res.intact = false;
            res.failed_sequence = expected_seq;
            res.diagnostic = "SHA-256 record integrity violation (1-byte tamper detected)";
            return res;
        }

        expected_prev = rec.record_sha256;
        ++res.records_verified;
        ++expected_seq;
    }

    res.intact = true;
    res.head_sha256_hex = CryptoUtils::to_hex(expected_prev.data(), 32);
    res.diagnostic = "Cryptographic chain verified intact";
    return res;
}

std::vector<SlabRecord> SlabVault::read_all(std::size_t max_records) const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<SlabRecord> out;
    std::ifstream ifs(file_path_, std::ios::binary);
    if (!ifs) return out;

    while (ifs.peek() != std::char_traits<char>::eof()) {
        std::array<char, 8> magic{};
        uint32_t version = 0, nlen = 0, tlen = 0, plen = 0;
        SlabRecord rec;
        if (!ifs.read(magic.data(), 8) || magic != kSlabMagic ||
            !read_pod(ifs, version) || version != kSlabVersion ||
            !read_pod(ifs, rec.sequence) || !read_pod(ifs, rec.timestamp_ns) ||
            !read_pod(ifs, nlen)) {
            break;
        }
        rec.node_id.resize(nlen);
        if (!ifs.read(rec.node_id.data(), static_cast<std::streamsize>(nlen)) || !read_pod(ifs, tlen)) break;
        rec.event_type.resize(tlen);
        if (!ifs.read(rec.event_type.data(), static_cast<std::streamsize>(tlen)) || !read_pod(ifs, plen)) break;
        rec.json_payload.resize(plen);
        if (!ifs.read(rec.json_payload.data(), static_cast<std::streamsize>(plen)) ||
            !ifs.read(reinterpret_cast<char*>(rec.prev_sha256.data()), 32) ||
            !ifs.read(reinterpret_cast<char*>(rec.record_sha256.data()), 32)) {
            break;
        }
        out.push_back(std::move(rec));
        if (max_records > 0 && out.size() >= max_records) break;
    }
    return out;
}

std::string SlabVault::head_hash_hex() const {
    std::lock_guard<std::mutex> lock(mu_);
    return CryptoUtils::to_hex(head_hash_.data(), 32);
}

uint64_t SlabVault::record_count() const {
    std::lock_guard<std::mutex> lock(mu_);
    return next_seq_ - 1;
}

} // namespace soc_common
EOF

# ==============================================================================
# 16. shared/include/soc_common/openvino_session.hpp
# ==============================================================================
cat << 'EOF' > "$ROOT/shared/include/soc_common/openvino_session.hpp"
#pragma once

#include <atomic>
#include <cstdint>
#include <memory>
#include <shared_mutex>
#include <string>
#include <vector>

#include <openvino/openvino.hpp>

namespace soc_common {

struct InferenceResult {
    std::vector<float> output;
    double latency_us = 0.0;
    std::string active_version;
};

class OpenVinoSession {
public:
    explicit OpenVinoSession(std::string device = "CPU");

    // Loads OpenVINO IR (.xml/.bin) with automatic native OpenVINO fallback to sibling .onnx if IR opset exceeds SDK
    void load_model(const std::string& model_path, const std::string& version_tag = "v1.0.0");

    // Thread-safe atomic live hot-swap (for zero-downtime Canary/Fleet OTA deployment)
    void hot_swap_model(const std::string& new_model_path, const std::string& new_version_tag);

    // Executes synchronous C++ OpenVINO inference with nanosecond timing
    [[nodiscard]] InferenceResult infer(const std::vector<float>& input) const;

    [[nodiscard]] std::size_t input_size() const;
    [[nodiscard]] std::size_t output_size() const;
    [[nodiscard]] std::string active_version() const;
    [[nodiscard]] std::string loaded_artifact_path() const;
    [[nodiscard]] uint64_t total_inferences() const;

private:
    struct CompiledState {
        ov::CompiledModel compiled_model;
        std::size_t input_elements = 0;
        std::size_t output_elements = 0;
        std::string version_tag;
        std::string artifact_path;
    };

    std::shared_ptr<CompiledState> compile_internal(const std::string& model_path,
                                                    const std::string& version_tag);

    std::string device_;
    ov::Core core_;
    mutable std::shared_mutex state_mu_;
    std::shared_ptr<CompiledState> state_;
    mutable std::atomic<uint64_t> infer_counter_{0};
};

} // namespace soc_common
EOF

# ==============================================================================
# 17. shared/src/openvino_session.cpp
# ==============================================================================
cat << 'EOF' > "$ROOT/shared/src/openvino_session.cpp"
#include "soc_common/openvino_session.hpp"

#include <chrono>
#include <cstring>
#include <filesystem>
#include <stdexcept>

namespace soc_common {

OpenVinoSession::OpenVinoSession(std::string device)
    : device_(std::move(device)) {}

std::shared_ptr<OpenVinoSession::CompiledState> OpenVinoSession::compile_internal(
    const std::string& model_path,
    const std::string& version_tag) {
    namespace fs = std::filesystem;
    std::shared_ptr<ov::Model> ov_model;
    std::string resolved_path = model_path;

    try {
        ov_model = core_.read_model(model_path);
    } catch (const std::exception& primary_err) {
        // If OpenVINO Python 2026 IR opset exceeds Ubuntu system C++ SDK 2024.0.0, seamlessly load sibling ONNX opset-13 into native OpenVINO
        fs::path candidate(model_path);
        if (candidate.extension() == ".xml") {
            fs::path sibling_onnx = candidate;
            sibling_onnx.replace_extension(".onnx");
            if (fs::exists(sibling_onnx)) {
                ov_model = core_.read_model(sibling_onnx.string());
                resolved_path = sibling_onnx.string();
            } else {
                throw std::runtime_error(std::string("OpenVINO read_model failed (") + primary_err.what() +
                                         ") and no sibling .onnx fallback exists at " + sibling_onnx.string());
            }
        } else {
            throw;
        }
    }

    auto compiled = core_.compile_model(ov_model, device_,
        ov::hint::performance_mode(ov::hint::PerformanceMode::LATENCY),
        ov::inference_num_threads(1));

    auto st = std::make_shared<CompiledState>();
    st->compiled_model = std::move(compiled);
    st->input_elements = ov::shape_size(ov_model->input().get_shape());
    st->output_elements = ov::shape_size(ov_model->output().get_shape());
    st->version_tag = version_tag;
    st->artifact_path = resolved_path;
    return st;
}

void OpenVinoSession::load_model(const std::string& model_path, const std::string& version_tag) {
    auto next_state = compile_internal(model_path, version_tag);
    std::unique_lock<std::shared_mutex> lock(state_mu_);
    state_ = std::move(next_state);
}

void OpenVinoSession::hot_swap_model(const std::string& new_model_path, const std::string& new_version_tag) {
    // Compile off the hot path before acquiring exclusive lock for sub-microsecond pointer swap
    auto next_state = compile_internal(new_model_path, new_version_tag);
    std::unique_lock<std::shared_mutex> lock(state_mu_);
    state_ = std::move(next_state);
}

InferenceResult OpenVinoSession::infer(const std::vector<float>& input) const {
    std::shared_ptr<CompiledState> local_state;
    {
        std::shared_lock<std::shared_mutex> lock(state_mu_);
        local_state = state_;
    }
    if (!local_state) {
        throw std::runtime_error("OpenVinoSession::infer called before load_model");
    }
    if (input.size() != local_state->input_elements) {
        throw std::invalid_argument("Input size mismatch: got " + std::to_string(input.size()) +
                                    ", expected " + std::to_string(local_state->input_elements));
    }

    auto t0 = std::chrono::steady_clock::now();
    ov::InferRequest req = local_state->compiled_model.create_infer_request();
    ov::Tensor in_tensor = req.get_input_tensor(0);
    std::memcpy(in_tensor.data<float>(), input.data(), input.size() * sizeof(float));
    req.infer();
    ov::Tensor out_tensor = req.get_output_tensor(0);
    const float* out_ptr = out_tensor.data<const float>();

    InferenceResult res;
    res.output.assign(out_ptr, out_ptr + local_state->output_elements);
    auto t1 = std::chrono::steady_clock::now();
    res.latency_us = std::chrono::duration<double, std::micro>(t1 - t0).count();
    res.active_version = local_state->version_tag;
    infer_counter_.fetch_add(1, std::memory_order_relaxed);
    return res;
}

std::size_t OpenVinoSession::input_size() const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    return state_ ? state_->input_elements : 0;
}

std::size_t OpenVinoSession::output_size() const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    return state_ ? state_->output_elements : 0;
}

std::string OpenVinoSession::active_version() const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    return state_ ? state_->version_tag : "unloaded";
}

std::string OpenVinoSession::loaded_artifact_path() const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    return state_ ? state_->artifact_path : "";
}

uint64_t OpenVinoSession::total_inferences() const {
    return infer_counter_.load(std::memory_order_relaxed);
}

} // namespace soc_common
EOF

# ==============================================================================
# 18. shared/include/soc_common/criteria_ast.hpp
# ==============================================================================
cat << 'EOF' > "$ROOT/shared/include/soc_common/criteria_ast.hpp"
#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

namespace soc_common {

using MetricMap = std::unordered_map<std::string, double>;

enum class CompareOp { GT, GE, LT, LE, EQ, NE };

struct CriteriaNode {
    enum class Kind { LEAF, ALL, ANY, NOT } kind = Kind::LEAF;
    std::string metric;
    CompareOp op = CompareOp::GE;
    double threshold = 0.0;
    std::vector<std::unique_ptr<CriteriaNode>> children;

    [[nodiscard]] bool evaluate(const MetricMap& metrics) const;
};

struct PolicyAction {
    std::string type; // "CBF_SAFE_CLAMP", "XDP_GLOBAL_BAN", "WX_SIGKILL", "SURGICAL_QUARANTINE", "DIVERT_TO_HONEYNET", "TRIGGER_XINFER_FORGE"
    std::unordered_map<std::string, std::string> params;
};

struct AutomationRule {
    std::string id;
    std::string name;
    bool enabled = true;
    int priority = 50;
    uint64_t cooldown_ms = 0;
    std::string mitre_technique;
    std::unique_ptr<CriteriaNode> root_condition;
    std::vector<PolicyAction> actions;
};

struct RuleMatch {
    std::string rule_id;
    std::string rule_name;
    int priority = 0;
    std::string mitre_technique;
    std::vector<PolicyAction> actions;
};

class CriteriaEngine {
public:
    void load_from_yaml_string(const std::string& yaml_text);
    void load_from_yaml_file(const std::string& file_path);

    // Evaluates all enabled rules in descending priority order with deterministic cooldown gating
    [[nodiscard]] std::vector<RuleMatch> evaluate(const MetricMap& metrics, uint64_t now_ms);

    [[nodiscard]] std::size_t rule_count() const { return rules_.size(); }

private:
    std::vector<AutomationRule> rules_;
    std::unordered_map<std::string, uint64_t> last_fired_ms_;
};

} // namespace soc_common
EOF

# ==============================================================================
# 19. shared/src/criteria_ast.cpp
# ==============================================================================
cat << 'EOF' > "$ROOT/shared/src/criteria_ast.cpp"
#include "soc_common/criteria_ast.hpp"

#include <algorithm>
#include <cmath>
#include <stdexcept>

#include <yaml-cpp/yaml.h>

namespace soc_common {

namespace {
CompareOp parse_op(const std::string& op_str) {
    if (op_str == ">") return CompareOp::GT;
    if (op_str == ">=") return CompareOp::GE;
    if (op_str == "<") return CompareOp::LT;
    if (op_str == "<=") return CompareOp::LE;
    if (op_str == "==") return CompareOp::EQ;
    if (op_str == "!=") return CompareOp::NE;
    throw std::invalid_argument("Unknown comparison operator in criteria rule: " + op_str);
}

std::unique_ptr<CriteriaNode> parse_condition(const YAML::Node& node) {
    auto out = std::make_unique<CriteriaNode>();
    if (node["all"]) {
        out->kind = CriteriaNode::Kind::ALL;
        for (const auto& child : node["all"]) {
            out->children.push_back(parse_condition(child));
        }
        return out;
    }
    if (node["any"]) {
        out->kind = CriteriaNode::Kind::ANY;
        for (const auto& child : node["any"]) {
            out->children.push_back(parse_condition(child));
        }
        return out;
    }
    if (node["not"]) {
        out->kind = CriteriaNode::Kind::NOT;
        out->children.push_back(parse_condition(node["not"]));
        return out;
    }
    out->kind = CriteriaNode::Kind::LEAF;
    out->metric = node["metric"].as<std::string>();
    out->op = parse_op(node["op"].as<std::string>());
    out->threshold = node["value"].as<double>();
    return out;
}
} // namespace

bool CriteriaNode::evaluate(const MetricMap& metrics) const {
    switch (kind) {
        case Kind::ALL:
            for (const auto& c : children) {
                if (!c->evaluate(metrics)) return false;
            }
            return !children.empty();
        case Kind::ANY:
            for (const auto& c : children) {
                if (c->evaluate(metrics)) return true;
            }
            return false;
        case Kind::NOT:
            return !children.empty() && !children[0]->evaluate(metrics);
        case Kind::LEAF: {
            auto it = metrics.find(metric);
            if (it == metrics.end() || std::isnan(it->second)) return false;
            const double v = it->second;
            switch (op) {
                case CompareOp::GT: return v > threshold;
                case CompareOp::GE: return v >= threshold;
                case CompareOp::LT: return v < threshold;
                case CompareOp::LE: return v <= threshold;
                case CompareOp::EQ: return std::abs(v - threshold) < 1e-9;
                case CompareOp::NE: return std::abs(v - threshold) >= 1e-9;
            }
        }
    }
    return false;
}

void CriteriaEngine::load_from_yaml_string(const std::string& yaml_text) {
    YAML::Node root = YAML::Load(yaml_text);
    if (!root["rules"] || !root["rules"].IsSequence()) {
        throw std::invalid_argument("Criteria YAML missing top-level 'rules' sequence");
    }

    std::vector<AutomationRule> parsed;
    for (const auto& r : root["rules"]) {
        AutomationRule rule;
        rule.id = r["id"].as<std::string>();
        rule.name = r["name"].as<std::string>(rule.id);
        rule.enabled = r["enabled"].as<bool>(true);
        rule.priority = r["priority"].as<int>(50);
        rule.cooldown_ms = r["cooldown_ms"].as<uint64_t>(0);
        rule.mitre_technique = r["mitre_technique"].as<std::string>("");
        rule.root_condition = parse_condition(r["condition"]);

        if (r["actions"] && r["actions"].IsSequence()) {
            for (const auto& a : r["actions"]) {
                PolicyAction act;
                act.type = a["type"].as<std::string>();
                for (auto it = a.begin(); it != a.end(); ++it) {
                    const std::string k = it->first.as<std::string>();
                    if (k != "type") {
                        act.params[k] = it->second.as<std::string>();
                    }
                }
                rule.actions.push_back(std::move(act));
            }
        }
        parsed.push_back(std::move(rule));
    }

    std::sort(parsed.begin(), parsed.end(), [](const AutomationRule& a, const AutomationRule& b) {
        return a.priority > b.priority;
    });
    rules_ = std::move(parsed);
    last_fired_ms_.clear();
}

void CriteriaEngine::load_from_yaml_file(const std::string& file_path) {
    YAML::Node root = YAML::LoadFile(file_path);
    YAML::Emitter emitter;
    emitter << root;
    load_from_yaml_string(emitter.c_str());
}

std::vector<RuleMatch> CriteriaEngine::evaluate(const MetricMap& metrics, uint64_t now_ms) {
    std::vector<RuleMatch> matches;
    for (const auto& rule : rules_) {
        if (!rule.enabled || !rule.root_condition) continue;
        if (rule.cooldown_ms > 0) {
            auto it = last_fired_ms_.find(rule.id);
            if (it != last_fired_ms_.end() && (now_ms - it->second) < rule.cooldown_ms) {
                continue;
            }
        }
        if (rule.root_condition->evaluate(metrics)) {
            last_fired_ms_[rule.id] = now_ms;
            matches.push_back(RuleMatch{
                rule.id, rule.name, rule.priority, rule.mitre_technique, rule.actions
            });
        }
    }
    return matches;
}

} // namespace soc_common
EOF

# ==============================================================================
# 20. shared/include/soc_common/mitre_catalog.hpp & src
# ==============================================================================
cat << 'EOF' > "$ROOT/shared/include/soc_common/mitre_catalog.hpp"
#pragma once

#include <optional>
#include <string>
#include <string_view>

namespace soc_common {

struct MitreEntry {
    std::string id;
    std::string tactic;
    std::string name;
    std::string domain; // "Enterprise" or "ICS"
};

class MitreCatalog {
public:
    static std::optional<MitreEntry> lookup(std::string_view technique_id);
};

} // namespace soc_common
EOF

cat << 'EOF' > "$ROOT/shared/src/mitre_catalog.cpp"
#include "soc_common/mitre_catalog.hpp"

#include <unordered_map>

namespace soc_common {

std::optional<MitreEntry> MitreCatalog::lookup(std::string_view technique_id) {
    static const std::unordered_map<std::string, MitreEntry> kCatalog = {
        {"T1498", {"T1498", "Impact", "Network Denial of Service (XDP Volumetric / GTP-U Flood)", "Enterprise"}},
        {"T1055", {"T1055", "Defense Evasion", "Process Injection / W^X Memory Violation", "Enterprise"}},
        {"T1046", {"T1046", "Discovery", "Network Service Discovery / Lateral Recon", "Enterprise"}},
        {"T1021", {"T1021", "Lateral Movement", "Remote Services Pivoting", "Enterprise"}},
        {"T0831", {"T0831", "Impact", "Manipulation of Control (RFC-Valid Physics Sabotage)", "ICS"}},
        {"T0855", {"T0855", "Impair Process Control", "Unauthorized Command Message (Modbus/IEC-104/CCSDS)", "ICS"}},
        {"T0836", {"T0836", "Impair Process Control", "Modify Parameter (CBF Safety Margin Breach)", "ICS"}},
        {"AML.T0051", {"AML.T0051", "Execution", "LLM Prompt Injection / GenAI Copilot Hijack", "Enterprise"}},
        {"AML.T0043", {"AML.T0043", "Defense Evasion", "Craft Adversarial Data / Concept Drift Evasion", "Enterprise"}}
    };
    auto it = kCatalog.find(std::string(technique_id));
    if (it == kCatalog.end()) return std::nullopt;
    return it->second;
}

} // namespace soc_common
EOF

# ==============================================================================
# 21. shared/include/soc_common/ring_telemetry.hpp (Lock-Free SPSC 60 FPS Ring)
# ==============================================================================
cat << 'EOF' > "$ROOT/shared/include/soc_common/ring_telemetry.hpp"
#pragma once

#include <array>
#include <atomic>
#include <cstddef>
#include <optional>

namespace soc_common {

template <typename T, std::size_t CapacityPow2>
class SpscRingBuffer {
    static_assert((CapacityPow2 & (CapacityPow2 - 1)) == 0, "CapacityPow2 must be power of two");

public:
    bool try_push(const T& item) noexcept {
        const std::size_t h = head_.load(std::memory_order_relaxed);
        const std::size_t next = (h + 1) & (CapacityPow2 - 1);
        if (next == tail_.load(std::memory_order_acquire)) {
            return false;
        }
        buf_[h] = item;
        head_.store(next, std::memory_order_release);
        return true;
    }

    std::optional<T> try_pop() noexcept {
        const std::size_t t = tail_.load(std::memory_order_relaxed);
        if (t == head_.load(std::memory_order_acquire)) {
            return std::nullopt;
        }
        T item = buf_[t];
        tail_.store((t + 1) & (CapacityPow2 - 1), std::memory_order_release);
        return item;
    }

private:
    std::array<T, CapacityPow2> buf_{};
    alignas(64) std::atomic<std::size_t> head_{0};
    alignas(64) std::atomic<std::size_t> tail_{0};
};

} // namespace soc_common
EOF

# ==============================================================================
# 22. shared/CMakeLists.txt
# ==============================================================================
cat << 'EOF' > "$ROOT/shared/CMakeLists.txt"
add_library(sentinel_soc_common STATIC
    src/crypto_mtls.cpp
    src/slab_envelope.cpp
    src/openvino_session.cpp
    src/criteria_ast.cpp
    src/mitre_catalog.cpp
)

target_include_directories(sentinel_soc_common PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(sentinel_soc_common PUBLIC
    sentinel_soc_proto
    openvino::runtime
    PkgConfig::YAML_CPP
    OpenSSL::Crypto
    OpenSSL::SSL
    Threads::Threads
)

sentinel_apply_hardening(sentinel_soc_common)
EOF

# ==============================================================================
# 23. tests/unit/* (4 Automated C++20 Milestone 1 Qualification Tests)
# ==============================================================================
cat << 'EOF' > "$ROOT/tests/unit/test_crypto_mtls.cpp"
#include "soc_common/crypto_mtls.hpp"
#include <cassert>
#include <iostream>

int main() {
    auto kp = soc_common::CryptoUtils::generate_ed25519_keypair();
    std::string manifest = R"({"model":"anomaly_bvae_ov","version":"v1.0.0","precision":"FP32"})";
    auto sig = soc_common::CryptoUtils::ed25519_sign(manifest.data(), manifest.size(), kp.private_key_pem);
    assert(sig.size() == 64);
    assert(soc_common::CryptoUtils::ed25519_verify(manifest.data(), manifest.size(), sig, kp.public_key_pem));

    // Mutate 1 byte -> verification MUST fail
    manifest[10] ^= 0x01;
    assert(!soc_common::CryptoUtils::ed25519_verify(manifest.data(), manifest.size(), sig, kp.public_key_pem));

    std::cout << "[PASS] test_crypto_mtls: Ed25519 signing & 1-byte tamper rejection verified.\n";
    return 0;
}
EOF

cat << 'EOF' > "$ROOT/tests/unit/test_slab_vault_tamper.cpp"
#include "soc_common/slab_envelope.hpp"
#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>

int main() {
    const auto path = std::filesystem::temp_directory_path() / "sentinel_soc_m1_test.slab";
    std::filesystem::remove(path);

    {
        soc_common::SlabVault vault(path);
        for (int i = 0; i < 50; ++i) {
            vault.append("vm2-client-it", "TELEMETRY_EVENT",
                         std::string(R"({"seq":)") + std::to_string(i) + R"(,"score":0.12})");
        }
        auto ok = vault.verify_chain();
        assert(ok.intact);
        assert(ok.records_verified == 50);
    }

    // Flip exactly 1 byte in the middle of the .slab file and verify 100% tamper detection
    {
        std::fstream fs(path, std::ios::binary | std::ios::in | std::ios::out);
        fs.seekg(0, std::ios::end);
        const auto sz = fs.tellg();
        const auto mid = sz / 2;
        fs.seekg(mid);
        char b = 0;
        fs.read(&b, 1);
        b ^= 0x01;
        fs.seekp(mid);
        fs.write(&b, 1);
        fs.flush();
    }

    bool threw_on_open = false;
    try {
        soc_common::SlabVault tampered_vault(path);
    } catch (const std::runtime_error&) {
        threw_on_open = true;
    }
    assert(threw_on_open);
    std::filesystem::remove(path);

    std::cout << "[PASS] test_slab_vault_tamper: 50-record SHA-256 chain & 1-byte tamper rejection verified.\n";
    return 0;
}
EOF

cat << 'EOF' > "$ROOT/tests/unit/test_criteria_ast.cpp"
#include "soc_common/criteria_ast.hpp"
#include <cassert>
#include <iostream>

int main() {
    const std::string policy_yaml = R"(
rules:
  - id: "RULE-CBF-001"
    name: "Physical CBF Boundary Containment"
    enabled: true
    priority: 100
    cooldown_ms: 0
    mitre_technique: "T0836"
    condition:
      any:
        - metric: "cbf_margin"
          op: "<="
          value: 0.0
        - all:
            - metric: "anomaly_score"
              op: ">="
              value: 0.85
            - metric: "xai_confidence"
              op: ">="
              value: 0.70
    actions:
      - type: "CBF_SAFE_CLAMP"
      - type: "XDP_GLOBAL_BAN"
        ttl_sec: "3600"

  - id: "RULE-DRIFT-FORGE-01"
    name: "Autonomous Long-Horizon xinfer-forge Trigger"
    enabled: true
    priority: 50
    cooldown_ms: 60000
    mitre_technique: "AML.T0043"
    condition:
      any:
        - metric: "rolling_fqr_pct"
          op: ">"
          value: 1.5
        - metric: "drift_kl_divergence"
          op: ">="
          value: 0.35
    actions:
      - type: "TRIGGER_XINFER_FORGE"
        profile: "endurance_long"
)";

    soc_common::CriteriaEngine engine;
    engine.load_from_yaml_string(policy_yaml);
    assert(engine.rule_count() == 2);

    // 1. Benign telemetry -> zero matches
    auto m0 = engine.evaluate({{"cbf_margin", 0.8}, {"anomaly_score", 0.1}, {"xai_confidence", 0.9}, {"rolling_fqr_pct", 0.4}, {"drift_kl_divergence", 0.05}}, 1000);
    assert(m0.empty());

    // 2. CBF breach -> immediate match
    auto m1 = engine.evaluate({{"cbf_margin", -0.02}, {"anomaly_score", 0.2}, {"xai_confidence", 0.2}}, 1005);
    assert(m1.size() == 1 && m1[0].rule_id == "RULE-CBF-001" && m1[0].actions.size() == 2);

    // 3. Drift threshold -> fires once, then suppressed during 60s cooldown
    auto m2 = engine.evaluate({{"cbf_margin", 0.5}, {"rolling_fqr_pct", 2.1}}, 2000);
    assert(m2.size() == 1 && m2[0].rule_id == "RULE-DRIFT-FORGE-01");
    auto m3 = engine.evaluate({{"cbf_margin", 0.5}, {"rolling_fqr_pct", 2.4}}, 10000);
    assert(m3.empty());
    auto m4 = engine.evaluate({{"cbf_margin", 0.5}, {"rolling_fqr_pct", 2.4}}, 65000);
    assert(m4.size() == 1 && m4[0].rule_id == "RULE-DRIFT-FORGE-01");

    std::cout << "[PASS] test_criteria_ast: Declarative AST evaluation, priority ordering & cooldown gating verified.\n";
    return 0;
}
EOF

cat << 'EOF' > "$ROOT/tests/unit/test_openvino_session.cpp"
#include "soc_common/openvino_session.hpp"

#include <algorithm>
#include <atomic>
#include <cassert>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <numeric>
#include <thread>
#include <vector>

int main() {
    const std::filesystem::path reg = "/home/kami/sentinel-soc-enterprise/models/ir_registry";
    const std::vector<std::pair<std::string, std::size_t>> models = {
        {"anomaly_bvae_ov/model.xml", 32},
        {"neural_shapley_xai_ov/model.xml", 32},
        {"counterfactual_cbf_ov/model.xml", 8},
        {"trism_guardrail_ov/model.xml", 32}
    };

    for (const auto& [rel_path, dim] : models) {
        const auto full = reg / rel_path;
        assert(std::filesystem::exists(full));

        soc_common::OpenVinoSession session("CPU");
        session.load_model(full.string(), "v1.0.0-baseline");
        assert(session.input_size() == dim);

        std::vector<float> vec(dim, 0.25f);
        // Warmup
        for (int i = 0; i < 50; ++i) {
            auto r = session.infer(vec);
            assert(!r.output.empty());
        }

        std::vector<double> lats;
        lats.reserve(500);
        for (int i = 0; i < 500; ++i) {
            auto r = session.infer(vec);
            lats.push_back(r.latency_us);
        }
        std::sort(lats.begin(), lats.end());
        const double mean = std::accumulate(lats.begin(), lats.end(), 0.0) / static_cast<double>(lats.size());
        const double p99 = lats[static_cast<std::size_t>(lats.size() * 0.99)];

        std::cout << "[PASS] OpenVINO C++ [" << rel_path << "] artifact=" << session.loaded_artifact_path()
                  << " | mean=" << std::fixed << std::setprecision(2) << mean
                  << " us | p99=" << p99 << " us\n";
    }

    // Verify concurrent atomic live model hot-swap (Canary OTA simulation)
    soc_common::OpenVinoSession swap_sess("CPU");
    const auto mpath = (reg / "anomaly_bvae_ov/model.xml").string();
    swap_sess.load_model(mpath, "v1.0.0");

    std::atomic<bool> running{true};
    std::atomic<bool> saw_v2{false};
    std::thread reader([&]() {
        std::vector<float> x(32, 0.1f);
        while (running.load(std::memory_order_relaxed)) {
            auto r = swap_sess.infer(x);
            if (r.active_version == "v2.0.0-canary") {
                saw_v2.store(true, std::memory_order_relaxed);
            }
        }
    });

    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    swap_sess.hot_swap_model(mpath, "v2.0.0-canary");
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    running.store(false, std::memory_order_relaxed);
    reader.join();

    assert(saw_v2.load());
    assert(swap_sess.active_version() == "v2.0.0-canary");
    std::cout << "[PASS] test_openvino_session: All 4 models + concurrent atomic hot-swap verified.\n";
    return 0;
}
EOF

cat << 'EOF' > "$ROOT/tests/CMakeLists.txt"
add_executable(test_crypto_mtls unit/test_crypto_mtls.cpp)
target_link_libraries(test_crypto_mtls PRIVATE sentinel_soc_common)
add_test(NAME test_crypto_mtls COMMAND test_crypto_mtls)

add_executable(test_slab_vault_tamper unit/test_slab_vault_tamper.cpp)
target_link_libraries(test_slab_vault_tamper PRIVATE sentinel_soc_common)
add_test(NAME test_slab_vault_tamper COMMAND test_slab_vault_tamper)

add_executable(test_criteria_ast unit/test_criteria_ast.cpp)
target_link_libraries(test_criteria_ast PRIVATE sentinel_soc_common)
add_test(NAME test_criteria_ast COMMAND test_criteria_ast)

add_executable(test_openvino_session unit/test_openvino_session.cpp)
target_link_libraries(test_openvino_session PRIVATE sentinel_soc_common)
add_test(NAME test_openvino_session COMMAND test_openvino_session)
EOF

# ==============================================================================
# 24. Root CMakeLists.txt & Makefile
# ==============================================================================
cat << 'EOF' > "$ROOT/CMakeLists.txt"
cmake_minimum_required(VERSION 3.24)
project(SentinelSocEnterprise VERSION 1.0.0 LANGUAGES CXX)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")
include(CompilerHardening)
include(FindSentinelEcosystem)
include(CTest)

# Generate C++ Protobuf & gRPC sources for all 8 enterprise contracts
set(PROTO_DIR "${CMAKE_CURRENT_SOURCE_DIR}/proto")
set(PROTO_GEN_DIR "${CMAKE_CURRENT_BINARY_DIR}/generated_proto")
file(MAKE_DIRECTORY "${PROTO_GEN_DIR}")

set(PROTO_FILES
    common
    fleet
    intelligence
    model_ota
    telemetry
    automation
    forge_studio
    copilot_trism
)

set(GENERATED_PROTO_SRCS "")
set(GENERATED_PROTO_HDRS "")

foreach(pf IN LISTS PROTO_FILES)
    set(pfile "${PROTO_DIR}/${pf}.proto")
    set(pb_cc "${PROTO_GEN_DIR}/${pf}.pb.cc")
    set(pb_h  "${PROTO_GEN_DIR}/${pf}.pb.h")
    set(grpc_cc "${PROTO_GEN_DIR}/${pf}.grpc.pb.cc")
    set(grpc_h  "${PROTO_GEN_DIR}/${pf}.grpc.pb.h")

    add_custom_command(
        OUTPUT "${pb_cc}" "${pb_h}" "${grpc_cc}" "${grpc_h}"
        COMMAND ${PROTOC_BIN}
            --proto_path=${PROTO_DIR}
            --cpp_out=${PROTO_GEN_DIR}
            --grpc_out=${PROTO_GEN_DIR}
            --plugin=protoc-gen-grpc=${GRPC_CPP_PLUGIN}
            ${pfile}
        DEPENDS ${pfile}
        COMMENT "Compiling gRPC/Protobuf contract: ${pf}.proto"
    )
    list(APPEND GENERATED_PROTO_SRCS "${pb_cc}" "${grpc_cc}")
    list(APPEND GENERATED_PROTO_HDRS "${pb_h}" "${grpc_h}")
endforeach()

add_library(sentinel_soc_proto STATIC ${GENERATED_PROTO_SRCS} ${GENERATED_PROTO_HDRS})
target_include_directories(sentinel_soc_proto PUBLIC "${PROTO_GEN_DIR}")
target_link_libraries(sentinel_soc_proto PUBLIC ${SENTINEL_GRPC_TARGETS})
target_compile_features(sentinel_soc_proto PUBLIC cxx_std_20)

add_subdirectory(shared)
add_subdirectory(tests)

include(PackagingDeb)
EOF

cat << 'EOF' > "$ROOT/Makefile"
.PHONY: models configure build test clean

VENV_PY := /home/kami/sentinel-soc-enterprise/.venv/bin/python3
BUILD_DIR := /home/kami/sentinel-soc-enterprise/build

models:
	$(VENV_PY) /home/kami/sentinel-soc-enterprise/models/build_baseline_openvino_models.py

configure:
	cmake -S /home/kami/sentinel-soc-enterprise -B $(BUILD_DIR) -DCMAKE_BUILD_TYPE=Release

build: configure
	cmake --build $(BUILD_DIR) -j$$(nproc)

test: models build
	ctest --test-dir $(BUILD_DIR) --output-on-failure

clean:
	rm -rf $(BUILD_DIR)
EOF

echo "[OK] Milestone 1 CMake, Protobuf (8 contracts), C++20 Shared Library & Unit Tests materialized."