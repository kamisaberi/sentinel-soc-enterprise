#!/usr/bin/env bash
set -euo pipefail
# Run on VM-1 (Ubuntu 26.04 Server, 10.50.0.10/24)
sudo apt-get update && sudo apt-get install -y \
  libyaml-cpp0.8 libssl3 libtbb12 libgrpc++1.51t64 libprotobuf32t64 python3-venv
sudo dpkg -i sentinel-soc-manager_1.0.0_amd64.deb || sudo apt-get install -f -y
sudo python3 -m venv /opt/sentinel-soc/venv
sudo /opt/sentinel-soc/venv/bin/pip install --upgrade pip
sudo /opt/sentinel-soc/venv/bin/pip install \
  openvino nncf openvino-genai torch onnx onnxscript numpy scipy scikit-learn pyyaml grpcio
sudo systemctl daemon-reload
sudo systemctl enable --now sentinel-managerd
echo "[OK] VM-1 Manager active | gRPC=10.50.0.10:50051 | HTTPS=https://10.50.0.10:8443/"
