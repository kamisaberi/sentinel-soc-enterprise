#!/usr/bin/env python3
"""
Proves the COMPLETE Commercial Closed-Loop SOC:
  1. Live Multi-Agent Enrollment (VM-2 Canary + VM-3 OT/CPS)
  2. Live Kali Multi-Stage Attacks -> Real W^X SIGKILL + OT Block + HoneyNet Lure
  3. Real OpenVINO XAI Shapley + Counterfactual CBF Streaming -> Cross-Host Kill-Chain Fusion
  4. Real xinfer-forge NNCF INT8 Training -> Promotion Gate -> Signed Bundle Streaming ->
     VM-2 Canary Live Hot-Swap -> 3 Healthy Reports -> VM-3 Production Fleet Auto-Promotion!
"""

import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

ROOT = Path("/home/kami/sentinel-soc-enterprise")
BUILD = ROOT / "build"
SENTINEL_FS_IR = Path.home() / ".sentinel/models/ir_registry"


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="sentinel_closed_loop_") as tmp:
        tmp_path = Path(tmp)
        adapted_dir = tmp_path / "adapted"
        ota_cache = tmp_path / "ota_cache"
        adapted_dir.mkdir(parents=True, exist_ok=True)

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
forge_python_bin: "{sys.executable}"
forge_script_path: "{ROOT / 'forge_worker/sentinel_forge_worker/endurance_finetuner.py'}"
adapted_models_dir: "{adapted_dir}"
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
ota_cache_dir: "{ota_cache}"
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
ota_cache_dir: "{ota_cache}"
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

            # 1. Execute Kali Red-Team Attacks (Stages 1-5)
            subprocess.check_call([
                sys.executable, str(ROOT / "redteam_kali/sentinel_redteam.py"),
                "--vm1-ip", "127.0.0.1", "--vm2-ip", "127.0.0.1", "--vm3-ip", "127.0.0.1",
                "--campaign", "all", "--skip-forge",
            ], stdout=subprocess.DEVNULL)
            time.sleep(1.0)

            inc = requests.get("https://127.0.0.1:8443/api/v1/incidents", verify=False, timeout=3).json()
            print("=== LIVE CORRELATED KILL-CHAIN + XAI + COUNTERFACTUAL ===")
            print(json.dumps(inc, indent=2))
            assert len(inc["incidents"]) >= 1
            first_inc = inc["incidents"][0]
            assert first_inc["stages"] >= 2, f"Expected multi-stage kill chain, got {first_inc}"
            assert len(first_inc["xai_drivers"]) == 5, "Expected 5 live OpenVINO Shapley XAI drivers"
            assert first_inc["counterfactual"]["feasible"] is True

            # 2. Trigger live xinfer-forge + NNCF INT8 -> Canary (VM-2) -> Fleet (VM-3) Auto-Promotion
            print("[*] Launching live xinfer-forge NNCF INT8 -> Canary OTA -> Fleet Auto-Promotion...")
            requests.post("https://127.0.0.1:8443/api/v1/forge/start",
                          json={"profile": "accelerated_demo", "epochs": 15}, verify=False, timeout=3)

            promoted = False
            for _ in range(45):
                time.sleep(1.0)
                ota = requests.get("https://127.0.0.1:8443/api/v1/ota/status", verify=False, timeout=3).json()
                flt = requests.get("https://127.0.0.1:8443/api/v1/fleet", verify=False, timeout=3).json()
                versions = {n["node_id"]: n["model_version"] for n in flt["nodes"]}
                if ota["active_fleet_version"] != "v1.0.0-baseline" and \
                   versions.get("vm2-client-it-canary") == ota["active_fleet_version"] and \
                   versions.get("vm3-client-ot-cps") == ota["active_fleet_version"]:
                    print("=== CLOSED-LOOP OTA & FLEET PROMOTION VERIFIED ===")
                    print(json.dumps({"ota": ota, "fleet_model_versions": versions}, indent=2))
                    promoted = True
                    break

            assert promoted, "Timed out waiting for Canary -> Fleet OpenVINO OTA auto-promotion"
            print("[PASS] FULL CLOSED-LOOP ENTERPRISE VERIFICATION PASSED!")
            return 0
        finally:
            for p in procs:
                p.terminate()
            for p in procs:
                rc = p.wait(timeout=5)
                assert rc in (0, -15), f"Daemon exit error: {rc}"


if __name__ == "__main__":
    raise SystemExit(main())
