#!/usr/bin/env bash
set -euo pipefail
# Run on VM-4 (Kali Linux, 10.50.0.40/24) after copying redteam_kali/
python3 -m pip install --break-system-packages -r redteam_kali/requirements.txt || sudo apt-get install -y python3-requests python3-scapy python3-rich
echo "[OK] VM-4 Kali Red-Team ready. Launch: python3 redteam_kali/sentinel_redteam.py --vm1-ip 10.50.0.10 --vm2-ip 10.50.0.20 --vm3-ip 10.50.0.30 --campaign all"
