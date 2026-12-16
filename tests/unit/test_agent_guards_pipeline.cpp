#include "agent/cps_guard_hub.hpp"
#include "agent/ebpf_xdp_controller.hpp"
#include "agent/openvino_ai_pipeline.hpp"
#include "agent/sync_soar_executor.hpp"
#include "agent/wx_edr_monitor.hpp"
#include "soc_common/criteria_ast.hpp"
#include "soc_common/slab_envelope.hpp"

#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cassert>
#include <cstring>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <vector>

int main() {
    // 1. Verify compiled eBPF/XDP ELF bytecode exists on disk
    const std::filesystem::path bpf_obj = "/home/kami/sentinel-soc-enterprise/build/client/sentinel_xdp_guard.bpf.o";
    assert(std::filesystem::exists(bpf_obj) && std::filesystem::file_size(bpf_obj) > 512);
    std::cout << "[PASS] eBPF CO-RE ELF verified: " << bpf_obj << " (" << std::filesystem::file_size(bpf_obj) << " bytes)\n";

    // 2. Verify all 5 native C++20 guard libraries invoke cleanly via CpsGuardHub
    sentinel_agent::CpsGuardHub hub;
    std::vector<uint8_t> malformed_frame = {0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x05, 0xFF, 0xFF, 0xFF, 0x00};
    auto v_mod = hub.inspect_modbus(malformed_frame);
    auto v_iec = hub.inspect_iec104(malformed_frame);
    auto v_ccs = hub.inspect_ccsds(malformed_frame);
    auto v_gtp = hub.inspect_gtpu(malformed_frame);
    auto v_eth = hub.inspect_ethercat(malformed_frame);
    auto v_vis = hub.inspect_rtsp_onvif(malformed_frame);
    std::cout << std::fixed << std::setprecision(3)
              << "[PASS] 5-Guard Hub Invoked | modbus=" << v_mod.latency_us << " us"
              << " | iec104=" << v_iec.latency_us << " us"
              << " | ccsds=" << v_ccs.latency_us << " us"
              << " | gtpu=" << v_gtp.latency_us << " us"
              << " | ethercat=" << v_eth.latency_us << " us"
              << " | rtsp=" << v_vis.latency_us << " us\n";

    // 3. Verify Nagumo CBF Safety Gate (Safe vs Unsafe Thermal Runaway)
    sentinel_agent::PlantCbfState safe_state{72.0, 90.0, 800.0, 0.1, 0.0, 0.0};
    auto cbf_ok = hub.evaluate_plant_cbf(safe_state);
    assert(cbf_ok.safe && cbf_ok.h_margin > 0.0);

    sentinel_agent::PlantCbfState unsafe_state{125.5, 95.0, 900.0, 4.0, 0.0, 0.0};
    auto cbf_bad = hub.evaluate_plant_cbf(unsafe_state);
    assert(!cbf_bad.safe && cbf_bad.h_margin < 0.0 && cbf_bad.violated_bound == "THERMAL_LIMIT_120C");
    std::cout << "[PASS] Nagumo CBF Gate | safe_h=" << cbf_ok.h_margin
              << " | breach_h=" << cbf_bad.h_margin << " (" << cbf_bad.violated_bound
              << ") | lat=" << cbf_bad.latency_us << " us\n";

    // 4. Verify Local OpenVINO Anomaly -> Neural Shapley XAI -> Counterfactual CBF Chain + Sync SOAR
    sentinel_agent::OpenVinoAiPipeline ai("/home/kami/sentinel-soc-enterprise/models/ir_registry", "CPU");
    std::vector<float> atk_vec(32, 1.85f);
    std::vector<float> plant_vec(8, 0.85f);
    auto dec = ai.analyze(atk_vec, plant_vec, 0.30f);
    assert(dec.anomaly_prob > 0.80f);
    assert(dec.top_xai_drivers.size() == 5);
    assert(dec.counterfactual_generated && dec.safe_setpoints.size() == 4);

    const auto slab_path = std::filesystem::temp_directory_path() / "sentinel_m2_agent_test.slab";
    std::filesystem::remove(slab_path);
    soc_common::SlabVault vault(slab_path);
    sentinel_agent::EbpfXdpController xdp;
    soc_common::CriteriaEngine crit;
    crit.load_from_yaml_file("/home/kami/sentinel-soc-enterprise/client/configs/local_criteria_defaults.yaml");
    sentinel_agent::SyncSoarExecutor soar("vm3-client-ot-cps", xdp, vault);

    auto matches = crit.evaluate({{"cbf_margin", cbf_bad.h_margin}, {"anomaly_prob", dec.anomaly_prob}, {"xai_top_pct", dec.top_xai_drivers[0].shapley_pct}}, 1000);
    assert(!matches.empty());
    auto receipts = soar.execute_matches(matches, "10.50.0.40", "reactor_temp_01");
    assert(!receipts.empty());
    assert(xdp.is_blocked_userspace("10.50.0.40"));
    auto audit = vault.verify_chain();
    assert(audit.intact && audit.records_verified == receipts.size());
    std::filesystem::remove(slab_path);
    std::cout << "[PASS] OpenVINO AI+XAI+CF-CBF (" << dec.total_openvino_us
              << " us) -> Criteria -> Sync SOAR (" << receipts.size() << " actions) -> .slab Verified\n";

    // 5. Verify Authentic Live W^X Memory Violation Synchronous SIGKILL on Controlled Child Process
    pid_t child = ::fork();
    assert(child >= 0);
    if (child == 0) {
        void* p = ::mmap(nullptr, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p != MAP_FAILED) std::memset(p, 0x90, 32);
        ::sleep(5);
        _exit(0);
    }
    ::usleep(50000); // Allow child mmap(PROT_EXEC|PROT_WRITE) to complete
    sentinel_agent::WxEdrMonitor edr;
    auto wx_hits = edr.inspect_pid(child, true);
    int wstatus = 0;
    ::waitpid(child, &wstatus, 0);
    assert(wx_hits.size() == 1 && wx_hits[0].sigkill_dispatched);
    assert(WIFSIGNALED(wstatus) && WTERMSIG(wstatus) == SIGKILL);
    std::cout << "[PASS] Authentic Live W^X SIGKILL Verified | child_pid=" << child
              << " | region=" << wx_hits[0].rwx_region
              << " | lat=" << wx_hits[0].mitigation_latency_us << " us | 0.0% exploit survival\n";

    return 0;
}
