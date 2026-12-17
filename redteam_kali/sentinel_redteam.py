#!/usr/bin/env python3
"""
Blackbox Sentinel — Kali Linux VM-4 Red-Team Adversary Benchmark v2.0
Runs coordinated concurrent multi-stage APT attacks, 3000-pkt XDP/GTP-U flood,
10-vector GenAI/SCADA battery, and xinfer-forge Canary -> Fleet verification.
"""

import argparse
import concurrent.futures
import importlib
import json
import sys
import time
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


def _check_local_ip(ip: str) -> bool:
    import subprocess
    try:
        out = subprocess.check_output(["ip", "-o", "-4", "addr", "show"], text=True)
        return ip in out
    except Exception:
        return False

def _snapshot_fleet(vm1_ip: str, https_port: int) -> dict:
    try:
        return requests.get(f"https://{vm1_ip}:{https_port}/api/v1/fleet", verify=False, timeout=3).json()
    except Exception:
        return {"nodes": []}


def main() -> None:
    ap = argparse.ArgumentParser(description="Blackbox Sentinel Kali Linux Red-Team Benchmark v2.0")
    ap.add_argument("--vm1-ip", default="10.50.0.10")
    ap.add_argument("--vm2-ip", default="10.50.0.20")
    ap.add_argument("--vm3-ip", default="10.50.0.30")
    ap.add_argument("--https-port", type=int, default=8443)
    ap.add_argument("--campaign", choices=["1", "2", "3", "4", "5", "6", "all"], default="all")
    ap.add_argument("--flood-packets", type=int, default=3000)
    ap.add_argument("--forge-epochs", type=int, default=25)
    ap.add_argument("--skip-forge", action="store_true")
    ap.add_argument("--wait-ota", action="store_true", help="Wait up to 60s for Canary -> Fleet OTA promotion")
    args = ap.parse_args()

    pre_fleet = _snapshot_fleet(args.vm1_ip, args.https_port)
    pre_xdp = sum(n.get("ebpf_drops", 0) for n in pre_fleet.get("nodes", []))

    report = {}
    if args.campaign == "all":
        # Coordinated simultaneous multi-domain strike before XDP ban propagates across the 250ms tick
        # Use rotated IP aliases if available, otherwise default IP
        ip_hn = "10.50.0.41" if _check_local_ip("10.50.0.41") else None
        ip_ot = "10.50.0.42" if _check_local_ip("10.50.0.42") else None
        ip_wx = "10.50.0.43" if _check_local_ip("10.50.0.43") else None

        report["stage_1_honeynet_recon"] = c4.run(args.vm2_ip, args.vm3_ip, source_ip=ip_hn)
        report["stage_2_ot_multi_vector"] = c3.run(args.vm3_ip, 5020, 2404, source_ip=ip_ot)
        report["stage_3_wx_exploit"] = c2.run(args.vm2_ip, 8080, source_ip=ip_wx)

        report["stage_4_xdp_gtpu_flood"] = c1.run(args.vm2_ip, args.vm3_ip, packets=args.flood_packets)
        report["stage_5_genai_10_vector"] = c5.run(args.vm1_ip, args.https_port)
        if not args.skip_forge:
            report["stage_6_drift_forge"] = c6.run(args.vm1_ip, args.https_port, epochs=args.forge_epochs)
    else:
        if args.campaign == "1": report["stage_1_xdp_flood"] = c1.run(args.vm2_ip, args.vm3_ip, packets=args.flood_packets)
        if args.campaign == "2": report["stage_2_wx_probe"] = c2.run(args.vm2_ip, 8080)
        if args.campaign == "3": report["stage_3_ot_sabotage"] = c3.run(args.vm3_ip, 5020, 2404)
        if args.campaign == "4": report["stage_4_honeynet"] = c4.run(args.vm2_ip, args.vm3_ip)
        if args.campaign == "5": report["stage_5_trism_injection"] = c5.run(args.vm1_ip, args.https_port)
        if args.campaign == "6": report["stage_6_drift_forge"] = c6.run(args.vm1_ip, args.https_port, epochs=args.forge_epochs)

    if args.wait_ota and not args.skip_forge:
        ota_final = {}
        for _ in range(60):
            time.sleep(1.0)
            ota = requests.get(f"https://{args.vm1_ip}:{args.https_port}/api/v1/ota/status", verify=False, timeout=3).json()
            ota_final = ota
            if ota.get("healthy_canary_reports", 0) >= 3 and ota.get("stage") == 3:
                break
        report["stage_7_ota_canary_promotion"] = ota_final

    time.sleep(1.0)
    post_fleet = _snapshot_fleet(args.vm1_ip, args.https_port)
    post_xdp = sum(n.get("ebpf_drops", 0) for n in post_fleet.get("nodes", []))
    incidents = requests.get(f"https://{args.vm1_ip}:{args.https_port}/api/v1/incidents", verify=False, timeout=3).json()
    health = requests.get(f"https://{args.vm1_ip}:{args.https_port}/api/v1/health", verify=False, timeout=3).json()

    report["live_scorecard"] = {
        "active_nodes": health.get("active_nodes"),
        "xdp_drops_before": pre_xdp,
        "xdp_drops_after": post_xdp,
        "xdp_drops_delta": post_xdp - pre_xdp,
        "correlated_incidents": len(incidents.get("incidents", [])),
        "raw_alerts_fused": incidents.get("total_raw_alerts", 0),
        "compression_ratio": incidents.get("compression_ratio", 1.0),
        "slab_records": health.get("slab_records"),
        "slab_intact": health.get("slab_intact"),
        "trism_upar_pct": health.get("trism_upar_pct"),
    }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
