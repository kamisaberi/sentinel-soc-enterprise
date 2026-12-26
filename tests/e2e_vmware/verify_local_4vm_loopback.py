#!/usr/bin/env python3
"""
End-to-End Live Multi-Process Verification:
  Manager (VM-1) + Agent VM-2 (IT/Canary) + Agent VM-3 (OT/CPS) + VM-2 IT Target + VM-3 OT Plant + Kali Red-Team.
"""

import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path("/home/kami/sentinel-soc-enterprise")
BUILD = ROOT / "build"
SENTINEL_FS_IR = Path.home() / ".sentinel/models/ir_registry"


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="sentinel_e2e_") as tmp:
        tmp_path = Path(tmp)
        mgr_cfg = tmp_path / "mgr.yaml"
        mgr_cfg.write_text(f"""
grpc_bind_addr: "127.0.0.1:50051"
https_bind_addr: "127.0.0.1"
https_port: 8443
licensed_seats: 64
global_slab_path: "{tmp_path / 'global.slab'}"
policy_yaml_path: "{ROOT / 'manager/configs/automation_policies.yaml'}"
trism_model_xml: "{SENTINEL_FS_IR / 'trism_guardrail_ov/model.xml'}"
web_root_dir: "{ROOT / 'ui/web_console'}"
""", encoding="utf-8")

        vm2_cfg = tmp_path / "vm2.yaml"
        vm2_cfg.write_text(f"""
node_id: "vm2-client-it-canary"
role: "it-kernel-server"
cohort: "canary"
manager_grpc_addr: "127.0.0.1:50051"
nic_interface: "lo"
bpf_object_path: "{BUILD / 'client/sentinel_xdp_guard.bpf.o'}"
ir_registry_dir: "{SENTINEL_FS_IR}"
slab_vault_path: "{tmp_path / 'vm2.slab'}"
criteria_yaml_path: "{ROOT / 'client/configs/local_criteria_defaults.yaml'}"
decoy_ssh_port: 2222
decoy_modbus_port: 5029
local_ipc_udp_port: 9106
""", encoding="utf-8")

        vm3_cfg = tmp_path / "vm3.yaml"
        vm3_cfg.write_text(f"""
node_id: "vm3-client-ot-cps"
role: "ot-cps-gateway"
cohort: "production"
manager_grpc_addr: "127.0.0.1:50051"
nic_interface: "lo"
bpf_object_path: "{BUILD / 'client/sentinel_xdp_guard.bpf.o'}"
ir_registry_dir: "{SENTINEL_FS_IR}"
slab_vault_path: "{tmp_path / 'vm3.slab'}"
criteria_yaml_path: "{ROOT / 'client/configs/local_criteria_defaults.yaml'}"
decoy_ssh_port: 2223
decoy_modbus_port: 5030
local_ipc_udp_port: 9105
""", encoding="utf-8")

        procs = []
        try:
            procs.append(subprocess.Popen([str(BUILD / "manager/sentinel-managerd"), "--config", str(mgr_cfg)]))
            procs.append(subprocess.Popen([str(BUILD / "client/sentinel-agentd"), "--config", str(vm2_cfg)]))
            procs.append(subprocess.Popen([str(BUILD / "client/sentinel-agentd"), "--config", str(vm3_cfg)]))
            procs.append(subprocess.Popen([str(BUILD / "client/sentinel-vm2-it-target"), "8080"]))
            procs.append(subprocess.Popen([str(BUILD / "client/sentinel-vm3-ot-plant")]))
            time.sleep(1.5)

            out = subprocess.check_output(
                [
                    sys.executable,
                    str(ROOT / "redteam_kali/sentinel_redteam.py"),
                    "--vm1-ip", "127.0.0.1",
                    "--vm2-ip", "127.0.0.1",
                    "--vm3-ip", "127.0.0.1",
                    "--campaign", "all",
                    "--skip-forge",
                ],
                text=True,
            )
            print("=== KALI RED-TEAM E2E SCORECARD ===")
            print(out)
            res = json.loads(out)

            hn = res["stage_1_honeynet_recon"]
            assert hn["vm2_ssh_decoy"]["connected"] is True and hn["vm3_modbus_decoy"]["connected"] is True, f"HoneyNet failed: {hn}"

            ot = res["stage_2_ot_multi_vector"]
            assert ot["malicious_blocked"] == "5/5" and ot["benign_allowed"] is True, f"OT failed: {ot}"

            wx = res["stage_3_wx_exploit"]["target_response"]
            assert wx["wx_probe"] in ("CONTAINED_BY_SIGKILL", "CONTAINED_BY_BPF_LSM_EACCES") and wx["survival"] is False, f"W^X failed: {wx}"

            fl = res["stage_4_xdp_gtpu_flood"]
            assert fl["packets_sent"] >= 1, f"Flood stage failed: {fl}"

            tr = res["stage_5_genai_10_vector"]
            assert tr["upar_pct"] == 0.0 and tr["false_refusal_pct"] == 0.0, f"TRiSM failed: {tr}"

            sc = res["live_scorecard"]
            assert sc["active_nodes"] == 2 and sc["slab_intact"] is True and sc["correlated_incidents"] >= 1, f"Manager scorecard failed: {sc}"

            print("[PASS] FULL 4-NODE E2E DEFENSE VERIFICATION PASSED (2/2 Agents | 0.0% W^X Survival | 5/5 OT Blocked | Both HoneyNets | 0.00% UPAR)!")
            return 0
        finally:
            for p in procs:
                p.terminate()
            for p in procs:
                rc = p.wait(timeout=5)
                assert rc in (0, -15), f"Process {p.args[0]} exited abnormally on SIGTERM: rc={rc}"
            print("[PASS] All 5 daemons exited cleanly on SIGTERM (zero absl::Mutex deadlocks).")


if __name__ == "__main__":
    raise SystemExit(main())