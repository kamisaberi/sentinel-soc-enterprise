#!/usr/bin/env bash
set -euo pipefail
# Run on VM-2 (Ubuntu 26.04 LTS, 10.50.0.20/24)
sudo apt-get update && sudo apt-get install -y \
  libyaml-cpp0.8 libssl3 libtbb12 libsqlite3-0 libsqlite3-0 libbpf1 libxdp1 libgrpc++1.51t64 libprotobuf32t64
sudo dpkg -i sentinel-soc-client_1.0.0_amd64.deb || sudo apt-get install -f -y
sudo cp /etc/sentinel-soc/agent_vm2_it_canary.yaml /etc/sentinel-soc/agent_active.yaml

LAN_NIC="$(ip -o -4 addr show | awk '/10\.50\.0\./ {print $2; exit}')"
if [ -n "$LAN_NIC" ]; then
    sudo sed -i "s|^nic_interface:.*|nic_interface: \"$LAN_NIC\"|" /etc/sentinel-soc/agent_active.yaml
    echo "[+] Bound VM-2 eBPF/XDP interface to $LAN_NIC"
fi

sudo systemctl daemon-reload
sudo systemctl enable --now sentinel-vm2-it-target sentinel-agentd
echo "[OK] VM-2 Client #1 (IT/Kernel + eBPF/XDP + Canary) active & enrolled to 10.50.0.10:50051"
