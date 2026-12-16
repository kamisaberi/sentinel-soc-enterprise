#!/usr/bin/env bash
set -euo pipefail
# Run on VM-2 (Ubuntu 26.04 LTS, 10.50.0.20/24) after copying sentinel-soc-client_1.0.0_amd64.deb
sudo apt-get update && sudo apt-get install -y libyaml-cpp0.8 libssl3 libbpf1 libxdp1 libgrpc++1.51t64 libprotobuf32t64
sudo dpkg -i sentinel-soc-client_1.0.0_amd64.deb || sudo apt-get install -f -y
sudo cp /etc/sentinel-soc/agent_vm2_it_canary.yaml /etc/sentinel-soc/agent_active.yaml
sudo ldconfig /opt/sentinel-soc/lib
sudo systemctl daemon-reload && sudo systemctl enable --now sentinel-agentd
echo "[OK] VM-2 Client #1 (IT/Kernel + eBPF/XDP + Canary Cohort) enrolled to 10.50.0.10:50051"
