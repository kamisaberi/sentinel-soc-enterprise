# 1. Distribute updated packages to the cluster hosts
/home/kami/sentinel-soc-enterprise/transfer.sh

# 2. On VM-2 (Client #1 IT/Canary — 10.50.0.20), execute:
bash ~/provision_vm2_client_it.sh && \
sudo systemctl restart sentinel-agentd sentinel-vm2-it-target && \
sudo /opt/sentinel-soc/bin/sentinel-agent-ctl attest-probe vm2-canary

# 3. On VM-3 (Client #2 OT/CPS — 10.50.0.30), execute:
bash ~/provision_vm3_client_ot.sh && \
sudo systemctl restart sentinel-agentd sentinel-vm3-ot-plant && \
sudo /opt/sentinel-soc/bin/sentinel-agent-ctl cbf-adaptive-probe && \
sudo /opt/sentinel-soc/bin/sentinel-agent-ctl vibration-probe

# 4. On VM-1 (Manager Host), launch the 60 FPS Qt6 Studio:
/opt/sentinel-soc/bin/sentinel-studio-qt --manager 10.50.0.10:50051