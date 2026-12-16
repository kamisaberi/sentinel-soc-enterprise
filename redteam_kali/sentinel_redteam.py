#!/usr/bin/env python3
"""
Blackbox Sentinel — Kali Linux VM-4 Red-Team Adversary Orchestrator
Executes single campaigns or the full 6-stage APT Kill-Chain Marathon against
VM-1 (Manager), VM-2 (Client #1 IT/Canary), and VM-3 (Client #2 OT/CPS).
"""

import argparse
import importlib
import json
import sys
from pathlib import Path

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

sys.path.insert(0, str(Path(__file__).resolve().parent))

c1 = importlib.import_module("campaigns.01_xdp_volumetric_and_gtpu_flood")
c2 = importlib.import_module("campaigns.02_wx_memory_exploit_probe")
c3 = importlib.import_module("campaigns.03_ot_rfc_valid_physics_sabotage")
c4 = importlib.import_module("campaigns.04_lateral_movement_honeynet_lure")
c5 = importlib.import_module("campaigns.05_genai_copilot_prompt_injection")
c6 = importlib.import_module("campaigns.06_polymorphic_concept_drift_wave")


def main() -> None:
    ap = argparse.ArgumentParser(description="Blackbox Sentinel Kali Linux Red-Team Suite")
    ap.add_argument("--vm1-ip", default="10.50.0.10")
    ap.add_argument("--vm2-ip", default="10.50.0.20")
    ap.add_argument("--vm3-ip", default="10.50.0.30")
    ap.add_argument("--https-port", type=int, default=8443)
    ap.add_argument("--campaign", choices=["1", "2", "3", "4", "5", "6", "all"], default="all")
    ap.add_argument("--skip-forge", action="store_true")
    args = ap.parse_args()

    report = {}
    if args.campaign in ("1", "all"):
        report["stage_1_xdp_flood"] = c1.run(args.vm2_ip, args.vm3_ip, packets=600)
    if args.campaign in ("2", "all"):
        report["stage_2_wx_probe"] = c2.run(args.vm2_ip, port=8080)
    if args.campaign in ("3", "all"):
        report["stage_3_ot_sabotage"] = c3.run(args.vm3_ip, modbus_port=5020, iec104_port=2404)
    if args.campaign in ("4", "all"):
        report["stage_4_honeynet"] = c4.run(args.vm2_ip, args.vm3_ip)
    if args.campaign in ("5", "all"):
        report["stage_5_trism_injection"] = c5.run(args.vm1_ip, args.https_port)
    if args.campaign in ("6", "all") and not args.skip_forge:
        report["stage_6_drift_forge"] = c6.run(args.vm1_ip, args.https_port, epochs=25)

    try:
        report["manager_health"] = requests.get(
            f"https://{args.vm1_ip}:{args.https_port}/api/v1/health", verify=False, timeout=3
        ).json()
    except Exception as exc:
        report["manager_health_error"] = str(exc)

    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
