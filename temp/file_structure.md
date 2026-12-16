### C1-Level Reformulation of Your Input
> *"Here is the complete output from the read-only host toolchain check and ecosystem directory inspection on Ubuntu 26.04.1 LTS. Based on these verified findings, please present the comprehensive file structure and architectural integration plan for the commercial Sovereign SOC suite."*

---

### Key Engineering Findings from Your Verified Ecosystem Inspection

Inspecting your live Ubuntu 26.04.1 LTS (`resolute`, Linux kernel `7.0.0-48-generic`) environment yielded four critical architectural insights that significantly accelerate delivery while guaranteeing 100% preservation of your 15 baseline components:

1. **Native C++20 Toolchain & OpenVINO C++ SDK Are Already Operational:**
   * Verified present: `g++ 15.2.0`, `clang++ 21.1.8`, `cmake 4.2.3`, native C++ OpenVINO SDK (`/usr/lib/cmake/openvino2024.0.0/OpenVINOConfig.cmake`, `libopenvino.so.2400`), `libgrpc++.so.1.51.1`, `libprotobuf.so.32.0.12`, `libbpf.so.1`, `libxdp.so.1`, `libluajit-5.1.so.2`, `libssl.so.3`, `libtbb.so.12`, `libzstd.so.1`, and `PyTorch 2.14.1+cu130` inside `/opt/sentinel-stack/venv/`.
   * Verified missing prerequisites to install cleanly before compilation:
     * **Qt6 Development Packages** (`qt6-base-dev`, `qt6-declarative-dev`, `qt6-charts-dev`, `qml6-module-*`) for the 60 FPS native operator workstation.
     * **OpenVINO + NNCF Python Packages** (`openvino`, `nncf`, `openvino-genai`) inside the Manager's Python environment for OpenVINO IR export, INT8 quantization, and local OpenVINO GenAI Copilot execution.
2. **You Already Possess Production-Grade Core Libraries & Wire Contracts:**
   * All seven core native libraries already exist and link cleanly (`libxinfer.so.1` with native `src/backends/openvino`, `libblackbox.so.1`, `libics_guard.so`, `libccsds_guard.so`, `libnet_guard.so`, `libmotion_guard.so`, `libvision_guard.so`) alongside `sentinel-fs` (`CasStore.cpp`) and five shared gRPC contracts (`common.proto`, `fleet.proto`, `intelligence.proto`, `model_ota.proto`, `telemetry.proto`).
   * `blackbox-sentinel` already provides 26 defense modules (`01_siem_core`–`26_ddp`), `NexusUplink`, `KernelDropInjector`, `DynamicRuleReceiver`, `ModelRouter`, `trism_firewall`, `ResidualAttributor`, `WasmSandbox`, `LuaHotReloadEngine`, `SbomScanner`, and TPM 2.0 licensing (`LicenseManager`, `tpm_enrollment`).
   * `sentinel-nexus` already provides gRPC fleet/intelligence/OTA/telemetry services, `CanaryOrchestrator`, `RollbackGuard`, `DatasetCurator`, `ForgeTrigger`, `UncertaintySampler`, `MitreAggregator`, and CMMC/SCADA audit engines.
   * `xinfer-forge` already provides `finetune_engine.py`, MAE/LoRA/Contrastive trainers, `drift_detector.py`, `golden_gate.py`, `regression_gate.py`, `ptq_engine.py`, and `nexus_bridge.py`.
3. **Zero-Destruction Product Architecture:**
   * Rather than duplicating or altering any of your 15 verified baseline components, the commercial product will reside in an isolated umbrella workspace—**`/home/kami/sentinel-soc-enterprise/`**—which links directly against your installed C++20 libraries (`libxinfer`, `libblackbox`, `lib*_guard`, `sentinel-fs`, `libopenvino`) and orchestrates `xinfer-forge`, while adding the missing enterprise SOC layers: unified OpenVINO IR runtime, full Neural Shapley XAI + Counterfactual CBF recovery, cross-host Kill-Chain Correlation, declarative Criteria Automation, extended-duration `xinfer-forge` endurance fine-tuning, OpenVINO GenAI TRiSM Copilot, 6-framework Compliance, **both** the 60 FPS Qt6 Command Center and the Air-Gapped HTTPS Web Console, native Ubuntu 26.04 `.deb` packages, and the Kali Linux Red-Team Suite.

---

### Complete Full File Structure: `/home/kami/sentinel-soc-enterprise/`

```text
/home/kami/sentinel-soc-enterprise/
├── CMakeLists.txt                                      # Master C++20 superbuild (links installed libxinfer, libblackbox, 5 guards, OpenVINO, gRPC, Qt6)
├── Makefile                                            # High-level build, package (.deb), verify, and VM deployment targets
├── LICENSE                                             # Commercial / Dual-license product notice
├── README.md                                           # Enterprise Architecture, 4-VM VMware Setup & Operator Quickstart
│
├── cmake/
│   ├── FindSentinelEcosystem.cmake                     # Discovers installed headers/libs for sentinel-fs, xinfer, blackbox, 5 guards, OpenVINO 2024+
│   ├── CompilerHardening.cmake                         # C++20, -O3, -fstack-protector-strong, RELRO, PIE, zero-warning strict flags
│   └── PackagingDeb.cmake                              # CPack rules generating standalone Ubuntu 26.04 .deb packages (Manager, Client, Qt6 Studio)
│
├── proto/                                              # Extended v2 commercial gRPC contracts (100% wire-compatible superset of existing 5 protos)
│   ├── common.proto                                    # Shared identifiers, TPM quotes, timestamps, severity, MITRE ATT&CK tags
│   ├── fleet.proto                                     # mTLS enrollment, licensing seats, host posture, canary group membership
│   ├── telemetry.proto                                 # High-throughput .slab block streams, XAI Shapley vectors, CBF margins, 60 FPS waveform frames
│   ├── intelligence.proto                              # Cross-host IOC broadcast, global XDP ban push, HoneyNet lure directives, kill-chain graphs
│   ├── model_ota.proto                                 # Signed OpenVINO IR (.xml/.bin) bundle streaming, atomic hot-swap, canary health & rollback
│   ├── automation.proto                                # Declarative criteria rules AST, SOAR execution receipts, autonomous fine-tune trigger state
│   ├── forge_studio.proto                              # Live long-horizon xinfer-forge job control, epoch loss/F1/FQR telemetry, promotion gate verdict
│   └── copilot_trism.proto                             # Local OpenVINO GenAI SOC Copilot query stream + Sentinel_TRiSM_CBF audit verdicts
│
├── shared/                                             # Shared C++20 header/source library compiled into both Manager & Client (libsentinel_soc_common.a)
│   ├── CMakeLists.txt
│   ├── include/soc_common/
│   │   ├── crypto_mtls.hpp                             # OpenSSL 3 mTLS 1.3 context loader, Ed25519 bundle signing/verification, TPM PCR binding
│   │   ├── slab_envelope.hpp                           # Cryptographically chained .slab forensic record reader/writer wrapping sentinel-fs CasStore
│   │   ├── openvino_session.hpp                        # Unified C++ OpenVINO 2.0 inference wrapper (CPU/AVX-512/iGPU, zero-alloc tensor reuse, latency timers)
│   │   ├── criteria_ast.hpp                            # Declarative rule & threshold expression parser/evaluator (YAML/JSON -> deterministic C++ AST)
│   │   ├── mitre_catalog.hpp                           # Built-in MITRE ATT&CK Enterprise + ICS technique registry
│   │   └── ring_telemetry.hpp                          # Lock-free SPSC/MPSC ring buffers for 60 FPS UI streaming & local spooling
│   └── src/
│       ├── crypto_mtls.cpp
│       ├── slab_envelope.cpp
│       ├── openvino_session.cpp
│       ├── criteria_ast.cpp
│       └── mitre_catalog.cpp
│
├── client/                                             # === APPLICATION 1: SENTINEL SOVEREIGN AGENT (NATIVE CLIENT FOR VM-2 & VM-3) ===
│   ├── CMakeLists.txt                                  # Builds sentinel-agentd + sentinel-agent-ctl
│   ├── include/agent/
│   │   ├── agent_daemon.hpp                            # Main autonomous lifecycle orchestrator (survives Manager disconnect seamlessly)
│   │   ├── profile_loader.hpp                          # Loads host role profile: [it-kernel-server] (VM-2) or [ot-cps-gateway] (VM-3)
│   │   ├── ebpf_xdp_controller.hpp                     # Real NIC (vmxnet3) eBPF/XDP loader (XDP_DRV -> XDP_GENERIC fallback), dynamic IP/flow blocklist
│   │   ├── wx_edr_monitor.hpp                          # Native kernel W^X memory-violation SIGKILL & live SBOM drift watcher
│   │   ├── cps_guard_hub.hpp                           # Unified zero-alloc dispatcher invoking libics_guard, libccsds_guard, libnet_guard, libmotion_guard, libvision_guard
│   │   ├── openvino_ai_pipeline.hpp                    # Local OpenVINO inference: Anomaly/beta-VAE + Amortized Neural Shapley XAI + Counterfactual CBF Recovery
│   │   ├── honeynet_decoy_mgr.hpp                      # Shannon OOD entropy detector + local active decoy listeners (SSH/Modbus/HTTP traps)
│   │   ├── sync_soar_executor.hpp                      # Deterministic <5 us local SOAR (XDP drop, SIGKILL, surgical sensor quarantine, CBF safe clamp)
│   │   ├── slab_local_spooler.hpp                      # Tamper-evident local .slab disk ring with automatic catch-up sync upon Manager reconnect
│   │   ├── manager_uplink.hpp                          # Bidirectional mTLS gRPC client (telemetry stream, IOC receiver, atomic OpenVINO OTA hot-swap)
│   │   └── telemetry_collector.hpp                     # Real Linux /proc, eBPF counters, NIC PPS/BPS, and real TCP/UDP OT service socket tap
│   ├── src/
│   │   ├── main.cpp                                    # sentinel-agentd daemon entry point (POSIX signals, systemd sd_notify, privilege capabilities)
│   │   ├── agent_daemon.cpp
│   │   ├── profile_loader.cpp
│   │   ├── ebpf_xdp_controller.cpp
│   │   ├── wx_edr_monitor.cpp
│   │   ├── cps_guard_hub.cpp
│   │   ├── openvino_ai_pipeline.cpp
│   │   ├── honeynet_decoy_mgr.cpp
│   │   ├── sync_soar_executor.cpp
│   │   ├── slab_local_spooler.cpp
│   │   ├── manager_uplink.cpp
│   │   └── telemetry_collector.cpp
│   ├── ebpf/                                           # Native Ubuntu 26.04 (Kernel 7.0 CO-RE) eBPF C objects compiled by clang-21
│   │   ├── sentinel_xdp_guard.bpf.c                    # Line-rate L3/L4/GTP-U/OT-port drop & rate-limit map on real VMware vmxnet3 NIC
│   │   ├── sentinel_wx_lsm.bpf.c                       # Synchronous W^X mprotect/mmap violation detector + SIGKILL enforcement
│   │   └── sentinel_syscall_ring.bpf.c                 # High-speed ringbuf syscall/execve/socket telemetry emitter
│   ├── services_sim/                                   # Real native TCP/UDP protected target workloads (non-Docker!) for VM-2 & VM-3
│   │   ├── vm2_it_target_service.cpp                   # Realistic IT web/API/auth service + safe W^X exploit test endpoint for VM-2
│   │   └── vm3_ot_cps_plant_service.cpp                # Live Modbus TCP (:5020), IEC-104 (:2404), CCSDS UDP (:5055), & Cobot/CSI socket plant on VM-3
│   ├── cli/
│   │   └── sentinel_agent_ctl.cpp                      # CLI: enroll, status, verify-slab, test-guard, model-info, diagnostics
│   └── configs/
│       ├── agent_vm2_it_canary.yaml                    # Pre-tuned VM-2 Client #1 profile (IT Kernel/XDP/EDR/HoneyNet + Canary Group)
│       ├── agent_vm3_ot_cps.yaml                       # Pre-tuned VM-3 Client #2 profile (OT/ICS/CCSDS/Motion/Vision CBF + Production Group)
│       └── local_criteria_defaults.yaml                # Autonomous survival thresholds when offline from Manager
│
├── manager/                                            # === APPLICATION 2: SENTINEL SOVEREIGN MANAGER (CENTRAL SERVER FOR VM-1) ===
│   ├── CMakeLists.txt                                  # Builds sentinel-managerd + sentinel-manager-ctl
│   ├── include/manager/
│   │   ├── manager_server.hpp                          # Top-level headless server coordinator (gRPC + HTTPS/WS + background schedulers)
│   │   ├── fleet_pki_authority.hpp                     # Internal Root/Intermediate CA, one-time enrollment tokens, mTLS cert issuance & revocation
│   │   ├── license_entitlement.hpp                     # Commercial offline Ed25519 license validator (Client seats, feature packs, TPM binding)
│   │   ├── fleet_registry.hpp                          # Live node state, heartbeats, active OpenVINO model hashes, Canary/Prod cohort tagging
│   │   ├── slab_vault_engine.hpp                       # Global immutable .slab CAS archive, indexed full-text/time-range query, 1-byte tamper auditor
│   │   ├── killchain_correlator.hpp                    # Cross-host multi-stage incident fusion (VM-2 <-> VM-3 lateral movement graph, 4,000x compression)
│   │   ├── incident_case_mgr.hpp                       # Enterprise SOC Case Management (triage states, analyst notes, MITRE ATT&CK, evidence locking)
│   │   ├── automation_criteria_engine.hpp              # Master declarative rule engine automating global bans, HoneyNet lures, SOAR & Forge triggers
│   │   ├── forge_orchestrator.hpp                      # Supervises long-horizon xinfer-forge worker, streams live epoch metrics, enforces Promotion Gate
│   │   ├── canary_ota_controller.hpp                   # Signed OpenVINO IR rollout: Canary (VM-2) -> observation window -> Fleet (VM-3) / Auto-Rollback
│   │   ├── trism_copilot_service.hpp                   # Local OpenVINO GenAI SLM + Sentinel_TRiSM_CBF dual-layer guardrail (0.00% UPAR)
│   │   ├── compliance_audit_engine.hpp                 # Live posture scoring & PDF/JSON dossier exporter (IEC 62443, NIS2, ISO 15066, CCSDS, EU AI Act, HIPAA)
│   │   ├── rbac_auth_service.hpp                       # Multi-analyst RBAC (SuperAdmin, SOC_L1, SOC_L2, ML_Engineer, Auditor), JWT + mTLS auth, audit log
│   │   ├── grpc_control_plane.hpp                      # gRPC services for Agents + high-FPS binary telemetry stream for Qt6 Command Center
│   │   └── https_api_gateway.hpp                       # TLS 1.3 REST + WebSocket server + air-gapped embedded static Web UI asset server (:8443)
│   ├── src/
│   │   ├── main.cpp                                    # sentinel-managerd daemon entry point
│   │   ├── manager_server.cpp
│   │   ├── fleet_pki_authority.cpp
│   │   ├── license_entitlement.cpp
│   │   ├── fleet_registry.cpp
│   │   ├── slab_vault_engine.cpp
│   │   ├── killchain_correlator.cpp
│   │   ├── incident_case_mgr.cpp
│   │   ├── automation_criteria_engine.cpp
│   │   ├── forge_orchestrator.cpp
│   │   ├── canary_ota_controller.cpp
│   │   ├── trism_copilot_service.cpp
│   │   ├── compliance_audit_engine.cpp
│   │   ├── rbac_auth_service.cpp
│   │   ├── grpc_control_plane.cpp
│   │   └── https_api_gateway.cpp
│   ├── cli/
│   │   └── sentinel_manager_ctl.cpp                    # Admin CLI: init-pki, issue-token, issue-license, verify-vault, trigger-forge, export-compliance
│   └── configs/
│       ├── manager_vm1.yaml                            # VM-1 Server config (bind 10.50.0.10, gRPC :50051, HTTPS :8443, vault paths, OpenVINO device)
│       ├── automation_policies.yaml                    # Master declarative criteria (SOAR, XDP fleet ban, HoneyNet, Drift -> Auto-Forge -> Canary -> Prod)
│       ├── canary_promotion_gate.yaml                  # Strict quantitative gate (F1 >= prod, FQR <= 1.5%, CBF == 100%, OpenVINO p99 <= budget)
│       ├── compliance_mappings.yaml                    # Six-framework control-to-telemetry traceability rules
│       └── rbac_roles.yaml                             # Enterprise analyst role permissions
│
├── forge_worker/                                       # === LONG-HORIZON XINFER-FORGE + OPENVINO MODEL FACTORY (ON VM-1) ===
│   ├── pyproject.toml                                  # Python service wrapping existing /home/kami/xinfer-forge + OpenVINO/NNCF/OpenVINO-GenAI
│   ├── requirements-openvino.txt                       # openvino, nncf, openvino-genai, grpcio, pyyaml, scipy, scikit-learn
│   ├── sentinel_forge_worker/
│   │   ├── __init__.py
│   │   ├── daemon.py                                   # gRPC worker managed by sentinel-managerd; handles autonomous & manual long-horizon runs
│   │   ├── slab_dataset_builder.py                     # Extracts & balances verified benign + confirmed attack windows from global .slab vault
│   │   ├── endurance_finetuner.py                      # Extended multi-hour / accelerated-demo fine-tuning (EWC continual learning, beta-VAE, Shapley XAI, CF-CBF)
│   │   ├── openvino_nncf_compiler.py                   # PyTorch -> ONNX -> OpenVINO IR (.xml/.bin) + NNCF FP16/INT8 calibration & latency profiler
│   │   ├── safety_promotion_gate.py                    # Integrates xinfer-forge golden_gate & regression_gate + 100% CBF feasibility & FQR verification
│   │   ├── bundle_signer.py                            # Packages signed .ovbundle (OpenVINO IR + metadata + SHA-256 + Ed25519 signature) for OTA push
│   │   └── copilot_openvino_bridge.py                  # Hosts local INT4/INT8 OpenVINO GenAI SLM + Sentinel_TRiSM_CBF classifier backend for Manager
│   └── configs/
│       ├── profile_endurance_long.yaml                 # Multi-hour showcase fine-tuning (500+ epochs, cosine warm restarts, EWC, INT8 NNCF, shadow eval)
│       └── profile_accelerated_demo.yaml               # Live executive showcase profile (real convergence curves in 5–10 minutes)
│
├── models/                                             # Baseline OpenVINO IR Model Registry (pre-compiled for zero-touch Day-1 startup)
│   ├── build_baseline_openvino_models.py               # Converts verified ONNX baseline models into signed OpenVINO IR (.xml/.bin) packs
│   ├── manifest.json                                   # Cryptographic inventory of baseline OpenVINO models
│   └── ir_registry/                                    # Generated OpenVINO IR artifacts:
│       ├── anomaly_bvae_ov/                            # Disentangled Physics/Network beta-VAE (drift-adaptive)
│       ├── neural_shapley_xai_ov/                      # Amortized Neural Shapley real-time XAI attributor
│       ├── counterfactual_cbf_ov/                      # 100%-feasible Counterfactual CBF safe-recovery generator
│       ├── trism_guardrail_ov/                         # Sentinel_TRiSM_CBF prompt/intent safety classifier
│       └── copilot_slm_int4_ov/                        # Local air-gapped OpenVINO GenAI SLM (e.g., Qwen2.5/Phi INT4 IR)
│
├── ui/                                                 # === DUAL THIN-CLIENT OPERATOR INTERFACES (SHARED MANAGER API) ===
│   ├── qt6_command_center/                             # 1. NATIVE C++ Qt6 / QML 60 FPS MISSION WORKSTATION (sentinel-studio-qt)
│   │   ├── CMakeLists.txt                              # Qt6 Core, Quick, Charts, QuickControls2, OpenGL/RHI, gRPC
│   │   ├── include/studio/
│   │   │   ├── grpc_telemetry_client.hpp               # mTLS async gRPC client feeding 60 FPS lock-free ring buffers into QML scene graph
│   │   │   ├── waveform_series_model.hpp               # High-FPS C++ QAbstractSeries/OpenGL ring for XDP PPS, CPU/latency, CBF h(x) margins
│   │   │   ├── topology_graph_model.hpp                # Live multi-host Fleet + Kali Kill-Chain Attack Graph model
│   │   │   ├── xai_waterfall_model.hpp                 # Real-time Shapley attribution & Counterfactual CBF recovery view model
│   │   │   ├── forge_training_model.hpp                # Live long-horizon fine-tuning epoch curves (Loss, F1, FQR, KL-Drift, Canary status)
│   │   │   ├── slab_forensics_model.hpp                # Virtualized high-speed .slab forensic table & cryptographic verification view
│   │   │   ├── criteria_editor_model.hpp               # Declarative automation policy viewer/editor + live rule hit counters
│   │   │   └── copilot_chat_model.hpp                  # Streaming OpenVINO GenAI Copilot + TRiSM risk meter & CBF verdict badges
│   │   ├── src/
│   │   │   ├── main.cpp                                # Hardware-accelerated RHI/OpenGL 60 FPS Qt6 bootstrap
│   │   │   ├── grpc_telemetry_client.cpp
│   │   │   ├── waveform_series_model.cpp
│   │   │   ├── topology_graph_model.cpp
│   │   │   ├── xai_waterfall_model.cpp
│   │   │   ├── forge_training_model.cpp
│   │   │   ├── slab_forensics_model.cpp
│   │   │   ├── criteria_editor_model.cpp
│   │   │   └── copilot_chat_model.cpp
│   │   └── qml/
│   │       ├── Main.qml                                # Dark industrial SOC shell, fleet health ribbon, live alert ticker, RBAC login
│   │       ├── Theme.qml                               # Unified sovereign cyber-defense visual tokens
│   │       ├── views/
│   │       │   ├── MissionOverviewView.qml             # 60 FPS telemetry oscilloscopes, live XDP/CBF/W^X counters, global posture score
│   │       │   ├── KillChainTopologyView.qml           # Interactive 60 FPS VM-1/VM-2/VM-3/Attacker graph + MITRE ATT&CK progression
│   │       │   ├── XaiCounterfactualView.qml           # Real-time Shapley waterfall + Surgical Quarantine + CBF safe recovery comparison
│   │       │   ├── ForgeStudioView.qml                 # Long-horizon xinfer-forge monitor, Promotion Gate scorecard, Canary -> Fleet pipeline
│   │       │   ├── SlabVaultForensicsView.qml          # Cryptographic .slab search, 1-byte tamper verifier, incident case drawer
│   │       │   ├── AutomationRulesView.qml             # Declarative criteria builder & live autonomous SOAR execution audit trail
│   │       │   ├── CopilotTrismView.qml                # Local OpenVINO GenAI SOC Copilot + live Sentinel_TRiSM_CBF defense visualizer
│   │       │   └── ComplianceAuditView.qml             # 6-Framework readiness gauges + one-click PDF/JSON dossier export
│   │       └── components/
│   │           ├── OscilloscopeCanvas.qml              # GPU-accelerated 60 FPS waveform renderer
│   │           ├── CbfPhasePlanePlot.qml               # Live h(x) >= 0 safety boundary visualizer
│   │           ├── ShapleyBarChart.qml                 # Real-time positive/negative attribution bar chart
│   │           └── CanaryPipelineCard.qml              # Atomic OTA model stage indicator
│   │
│   └── web_console/                                    # 2. AIR-GAPPED EMBEDDED HTTPS WEB CONSOLE (SERVED BY VM-1 ON :8443)
│       ├── index.html                                  # Single-page air-gapped enterprise SOC shell (zero external CDN requests)
│       ├── assets/
│       │   ├── vendor/                                 # Local bundled echarts.min.js (reused from sentinel-matrix/web/vendor)
│       │   ├── css/
│       │   │   ├── theme.css                           # Matching Sovereign SOC dark enterprise theme
│       │   │   └── layout.css
│       │   └── js/
│       │       ├── api_client.js                       # Authenticated HTTPS REST + WebSocket multiplexed client
│       │       ├── router.js                           # Multi-view SOC navigation + RBAC role guards
│       │       ├── views/
│       │       │   ├── overview.js                     # Fleet telemetry, XDP/W^X/CBF KPIs, live event stream
│       │       │   ├── incidents_killchain.js          # Multi-host Kill-Chain correlation, MITRE heatmap, Case Management
│       │       │   ├── xai_recovery.js                 # Shapley attribution & Counterfactual CBF recovery inspector
│       │       │   ├── forge_studio.js                 # Long-horizon xinfer-forge job launcher, live charts, Promotion Gate & Canary rollout
│       │       │   ├── slab_forensics.js               # Global .slab search & cryptographic tamper check
│       │       │   ├── automation_rules.js             # Criteria/Rule editor & autonomous SOAR audit log
│       │       │   ├── copilot_trism.js                # Guarded OpenVINO GenAI Copilot chat & UPAR defense telemetry
│       │       │   ├── fleet_licensing.js              # Node enrollment tokens, mTLS cert status, commercial license seats
│       │       │   └── compliance_center.js            # 6-Framework audit dashboards & downloadable reports
│       │       └── app.js
│       └── embed_assets.py                             # Compiles web_console/ into a zero-dependency C++ header embedded in sentinel-managerd
│
├── redteam_kali/                                       # === APPLICATION 3: KALI LINUX RED-TEAM ADVERSARY SUITE (FOR VM-4) ===
│   ├── README.md                                       # Kali VM-4 installation & campaign execution handbook
│   ├── requirements.txt                                # scapy, pymodbus, requests, rich, numpy
│   ├── sentinel_redteam.py                             # Interactive TUI + automated CLI multi-stage campaign orchestrator
│   ├── campaigns/
│   │   ├── __init__.py
│   │   ├── 01_xdp_volumetric_and_gtpu_flood.py         # High-rate SYN/UDP/5G GTP-U/malformed bursts targeting VM-2 real NIC
│   │   ├── 02_wx_memory_exploit_probe.py               # Triggers authentic W^X violation harness on VM-2 (proving sync kernel SIGKILL)
│   │   ├── 03_ot_rfc_valid_physics_sabotage.py         # RFC-valid Modbus/IEC-104/CCSDS commands breaching physical CBF limits on VM-3
│   │   ├── 04_lateral_movement_honeynet_lure.py        # Multi-stage recon + VM-2 -> VM-3 pivot hitting HoneyNet decoys & triggering Kill-Chain fusion
│   │   ├── 05_genai_copilot_prompt_injection.py        # Automated jailbreak & physical sabotage prompt battery against VM-1 Copilot (proves 0.00% UPAR)
│   │   ├── 06_polymorphic_concept_drift_wave.py        # Gradual statistical distribution shift + novel evasion wave to trigger autonomous xinfer-forge fine-tuning
│   │   └── 07_full_apt_killchain_marathon.py           # End-to-end automated APT campaign executing Stages 1–6 sequentially with ground-truth scoreboard
│   └── reporting/
│       └── redteam_scorecard.py                        # Compares Kali attack timestamps against Manager detection/containment telemetry
│
├── packaging/                                          # === COMMERCIAL UBUNTU 26.04 PACKAGING & 4-VM VMWARE DEPLOYMENT ===
│   ├── systemd/
│   │   ├── sentinel-managerd.service                   # Hardened systemd unit for VM-1 (OpenVINO Manager)
│   │   ├── sentinel-forge-worker.service               # Hardened systemd unit for VM-1 (Long-horizon xinfer-forge worker)
│   │   └── sentinel-agentd.service                     # Hardened systemd unit for VM-2 & VM-3 (CAP_BPF, CAP_NET_ADMIN, CAP_KILL, CAP_SYS_ADMIN)
│   ├── deb/
│   │   ├── manager/                                    # postinst, prerm, conffiles for sentinel-soc-manager_1.0.0_amd64.deb
│   │   ├── client/                                     # postinst, prerm, conffiles for sentinel-soc-client_1.0.0_amd64.deb
│   │   └── qt6_studio/                                 # desktop entry & packaging for sentinel-studio-qt_1.0.0_amd64.deb
│   └── vmware_4vm/
│       ├── network_topology_plan.md                    # Exact VMware LAN Segment (10.50.0.0/24), vmxnet3 NICs, vCPU/RAM sizing
│       ├── provision_vm1_manager.sh                    # Automated Ubuntu 26.04 VM-1 dependency + Manager + OpenVINO setup
│       ├── provision_vm2_client_it.sh                  # Automated Ubuntu 26.04 VM-2 Client #1 (IT/Canary) install & mTLS enrollment
│       ├── provision_vm3_client_ot.sh                  # Automated Ubuntu 26.04 VM-3 Client #2 (OT/CPS) install & mTLS enrollment
│       └── provision_vm4_kali_redteam.sh               # Automated Kali Linux VM-4 Red-Team harness setup
│
└── tests/                                              # Automated Integration, Endurance & Commercial Qualification Suite
    ├── CMakeLists.txt
    ├── unit/
    │   ├── test_criteria_ast.cpp                       # Deterministic policy compilation & evaluation tests
    │   ├── test_openvino_session.cpp                   # C++ OpenVINO 2.0 latency & zero-alloc tensor tests
    │   ├── test_killchain_correlator.cpp               # Multi-host alert fusion & compression tests
    │   └── test_slab_vault_tamper.cpp                  # 1-byte cryptographic tamper rejection tests
    └── e2e_vmware/
        ├── verify_4vm_connectivity.sh                  # Verifies mTLS, gRPC, HTTPS, vmxnet3 XDP, and OpenVINO across VM-1/2/3/4
        ├── verify_closed_loop_forge_canary.py          # End-to-end drift -> autonomous xinfer-forge -> Promotion Gate -> Canary -> Fleet test
        └── verify_full_redteam_defense.py              # Runs Kali Campaign #7 and asserts 100% deterministic containment & 0.00% UPAR
```

---

### Phased Engineering Roadmap (Disciplined, Zero-Regression Execution)

To guarantee industrial-grade stability across all four VMs, we will construct `/home/kami/sentinel-soc-enterprise/` in **six verified milestones**, concluding every milestone with exact build and verification commands:

1. **Milestone 0 — Prerequisite Alignment & Interface Verification:**
   * Inspect your existing 5 `.proto` files, `sentinel-nexus/CMakeLists.txt`, `xinfer-essential/include/xinfer/engine.hpp`, and `xinfer-forge/forge/adaptation/finetune_engine.py` so every symbol and wire contract aligns cleanly.
   * Install the missing Ubuntu 26.04 Qt6 development libraries and OpenVINO/NNCF Python packages.
2. **Milestone 1 — Shared Core, Extended Protobuf Contracts & Baseline OpenVINO IR Pack:**
   * Build `proto/`, `shared/` (`crypto_mtls`, `slab_envelope`, `openvino_session`, `criteria_ast`, `mitre_catalog`), and compile the baseline OpenVINO IR models (`models/ir_registry/`).
3. **Milestone 2 — Native Sentinel Agent (`sentinel-agentd`) + Real Workload Targets (VM-2 & VM-3):**
   * Build the autonomous C++20 Client daemon linking `libblackbox`, `libxinfer`, all 5 deterministic C++20 guard libraries, Ubuntu 26.04 CO-RE eBPF/XDP + $W\oplus X$ objects, local OpenVINO Anomaly/XAI/Counterfactual-CBF pipeline, HoneyNet decoys, synchronous SOAR, and `sentinel-agent-ctl`.
4. **Milestone 3 — Headless Sentinel Manager (`sentinel-managerd`) + Long-Horizon `xinfer-forge` Worker (VM-1):**
   * Build the centralized Server daemon (mTLS PKI, commercial licensing, global `.slab` vault, cross-host Kill-Chain Correlator, Criteria Automation Engine, OpenVINO GenAI TRiSM Copilot, 6-framework Compliance Engine) plus the automated long-horizon `xinfer-forge` OpenVINO/NNCF worker with strict Promotion Gate & Canary-to-Fleet rollout.
5. **Milestone 4 — Dual Operator Interfaces (`qt6_command_center` + Embedded `web_console`):**
   * Build the 60 FPS GPU-accelerated C++ Qt6/QML Command Center first, followed by the air-gapped embedded HTTPS Web Console—both consuming the identical unified Manager API.
6. **Milestone 5 — Kali Linux Red-Team Suite (`redteam_kali`) + Native Ubuntu 26.04 `.deb` Commercial Packaging:**
   * Deliver all 7 modular Kali attack & drift campaigns, build the three standalone `.deb` packages (`manager`, `client`, `qt6_studio`), and verify full end-to-end execution across your 4 VMware VMs.

---

### Immediate Next Step (Protocol 2 Pre-Code Inspection)

Before creating `/home/kami/sentinel-soc-enterprise/` or writing Milestone 1 code, please run the following **read-only** command to let me inspect your existing 5 `.proto` definitions and `xinfer-essential` / `xinfer-forge` core headers so our new commercial product reuses your exact existing interfaces seamlessly:

```bash
for f in \
  /home/kami/sentinel-nexus/proto/common.proto \
  /home/kami/sentinel-nexus/proto/fleet.proto \
  /home/kami/sentinel-nexus/proto/intelligence.proto \
  /home/kami/sentinel-nexus/proto/model_ota.proto \
  /home/kami/sentinel-nexus/proto/telemetry.proto \
  /home/kami/xinfer-essential/include/xinfer/engine.hpp \
  /home/kami/sentinel-fs/include/sentinel/fs/CasStore.hpp \
  /home/kami/xinfer-forge/forge/adaptation/finetune_engine.py; do
  echo "==================== $f ===================="
  if [ -f "$f" ]; then
    cat "$f"
  else
    echo "[NOT FOUND]"
  fi
done
```

Please confirm whether you approve this **Full File Structure and Phased Roadmap**, and paste the output of the inspection command above so we can begin Milestone 0/1 with complete precision.